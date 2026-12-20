import csv
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

candidates_file = Path("data/processed/kev_cloud_candidates.csv")
output_file = Path("data/raw/nvd_cves_2026-12-17.json")

with candidates_file.open(encoding="utf-8-sig", newline="") as file:
    included_ids = [
        row["cveID"]
        for row in csv.DictReader(file)
        if row["decision"].strip().casefold() == "include"
    ]

if not included_ids:
    raise SystemExit("No included CVEs found in the screening CSV.")

if len(included_ids) > 100:
    raise SystemExit(
        f"NVD accepts up to 100 CVE IDs per request; found {len(included_ids)}."
    )

if len(included_ids) != len(set(included_ids)):
    raise SystemExit("Duplicate CVE IDs found in the screening CSV.")

if output_file.exists():
    raise SystemExit(
        f"Snapshot already exists at {output_file}; it was left unchanged. "
        "If the included CVEs changed, choose a new dated output filename before fetching again."
    )

query = urlencode({"cveIds": ",".join(included_ids)})
request = Request(
    f"https://services.nvd.nist.gov/rest/json/cves/2.0?{query}",
    headers={"User-Agent": "BCA-cloud-security-project", "Accept": "application/json"},
)

try:
    with urlopen(request, timeout=60) as response:
        raw = response.read()

except HTTPError as error:
    raise SystemExit(f"NVD returned HTTP {error.code}: {error.reason}") from error

except URLError as error:
    raise SystemExit(f"Could not reach NVD: {error.reason}") from error

data = json.loads(raw)
output_file.parent.mkdir(parents=True, exist_ok=True)
output_file.write_bytes(raw)

returned_ids = {item["cve"]["id"] for item in data.get("vulnerabilities", [])}
missing_ids = sorted(set(included_ids) - returned_ids)

print("\n=== NVD fetch result ===")
print("Requested CVEs:", len(included_ids))
print("Returned NVD records:", len(returned_ids))
print("Missing from NVD response:", ", ".join(missing_ids) if missing_ids else "None")
print("NVD response timestamp:", data.get("timestamp"))
print("Saved snapshot:", output_file)

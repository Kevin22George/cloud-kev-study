import json
import re
from collections import Counter
from pathlib import Path
from urllib.request import Request, urlopen

import pandas as pd

source_url = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
snapshot = Path("data/raw/kev_catalog_2026-12-16.json")

if snapshot.exists():
    raw = snapshot.read_bytes()

else:
    request = Request(source_url, headers={"User-Agent": "BCA-cloud-security-project"})
    with urlopen(request, timeout=30) as response:
        raw = response.read()

    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_bytes(raw)

data = json.loads(raw)
df = pd.DataFrame(data["vulnerabilities"])
df = df[df["dateAdded"].between("2021-01-01", "2025-12-31")].copy()

# Broad exploratory terms to find candidates
terms = re.compile(
    r"cloud|virtuali[sz]|hyper.?v|hypervisor|virtual machine|vmware|vcenter|"
    r"esxi|vsphere|xen|openstack|kubernetes|docker|containerd|cri.?o|"
    r"openshift|rancher|amazon|aws|azure|google cloud|oracle cloud|ibm cloud|"
    r"alibaba|proxmox|nutanix|citrix|horizon|workspace one|tanzu|"
    r"cloud controller|opennebula",
    re.IGNORECASE,
)

names = df["vendorProject"].fillna("") + " " + df["product"].fillna("")
candidates = df[names.str.contains(terms)].copy()
columns = [
    "cveID",
    "dateAdded",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "shortDescription",
]

review = candidates[columns].copy()
review["decision"] = ""
review["product_group"] = ""
review["decision_reason"] = ""

output = Path("data/processed/kev_cloud_candidates.csv")
output.parent.mkdir(parents=True, exist_ok=True)

if output.exists():
    previous = pd.read_csv(output, dtype=str).fillna("").set_index("cveID")
    for column in ["decision", "product_group", "decision_reason"]:
        if column in previous:
            review[column] = review["cveID"].map(previous[column]).fillna("")
        else:
            review[column] = ""
else:
    review["decision"] = ""
    review["product_group"] = ""
    review["decision_reason"] = ""

review.to_csv(output, index=False)

decisions = review["decision"].str.strip().str.casefold()

if not decisions.isin({"include", "exclude"}).all():
    raise SystemExit(
        "Every candidate needs an Include or Exclude decision before analysis."
    )

if review["cveID"].duplicated().any():
    raise SystemExit("Duplicate CVE IDs found in the candidate worksheet.")
included = review.loc[decisions.eq("include")].copy()

if included["product_group"].fillna("").str.strip().eq("").any():
    raise SystemExit("Every included CVE needs a product_group before analysis.")

valid_groups = {
    "Cloud access/delivery",
    "Cloud application/data service",
    "Cloud management",
    "Virtualization",
}

if not included["product_group"].isin(valid_groups).all():
    raise SystemExit("An included CVE has an unrecognized product_group.")

if review["decision_reason"].fillna("").str.strip().eq("").any():
    raise SystemExit("Every candidate needs a decision_reason before analysis.")

print("\n=== KEV catalog and screening ===")
print("Catalog version:", data.get("catalogVersion"))
print("Entries added 2021–2025:", len(df))
print("Exploratory candidates:", len(review))
print("Candidates by vendor:")
print(review["vendorProject"].value_counts().to_string())
print("Saved review sheet:", output)

nvd_snapshot = Path("data/raw/nvd_cves_2026-12-17.json")

if not nvd_snapshot.exists():
    raise SystemExit("Missing NVD snapshot: run fetch_nvd.py first.")

nvd_data = json.loads(nvd_snapshot.read_bytes())
nvd_rows = []

for item in nvd_data.get("vulnerabilities", []):
    cve = item["cve"]
    metrics = cve.get("metrics", {}).get("cvssMetricV31", [])
    metric = next(
        (metric for metric in metrics if metric.get("type") == "Primary"), None
    )

    if metric is None and metrics:
        metric = metrics[0]
    metric = metric or {}
    cvss = metric.get("cvssData", {})
    cwe_ids = sorted(
        {
            weakness.get("value")
            for entry in cve.get("weaknesses", [])
            for weakness in entry.get("description", [])
            if weakness.get("value")
        }
    )
    nvd_rows.append(
        {
            "cveID": cve["id"],
            "nvd_published_date": cve.get("published", "")[:10],
            "cvss31_score": cvss.get("baseScore"),
            "cvss31_severity": cvss.get("baseSeverity"),
            "cvss31_vector": cvss.get("vectorString"),
            "cvss31_source": metric.get("source", ""),
            "cvss31_source_type": metric.get("type", ""),
            "cwe_ids": ";".join(cwe_ids),
        }
    )

record_ids = [row["cveID"] for row in nvd_rows]

if len(record_ids) != len(set(record_ids)):
    raise SystemExit("Duplicate CVE IDs found in the NVD snapshot.")

requested_ids = set(included["cveID"])
returned_ids = set(record_ids)

if requested_ids != returned_ids:
    missing = sorted(requested_ids - returned_ids)
    unexpected = sorted(returned_ids - requested_ids)
    raise SystemExit(
        f"NVD snapshot IDs do not match the included sample. Missing: {missing}; unexpected: {unexpected}"
    )

analysis = included.merge(
    pd.DataFrame(nvd_rows), on="cveID", how="left", validate="one_to_one"
)

if (
    analysis[["nvd_published_date", "cvss31_score", "cvss31_severity"]]
    .isna()
    .any()
    .any()
):
    raise SystemExit(
        "An included CVE is missing its NVD publication date or selected CVSS v3.1 metric."
    )
analysis["kev_listing_delay_days"] = (
    pd.to_datetime(analysis["dateAdded"])
    - pd.to_datetime(analysis["nvd_published_date"])
).dt.days

analysis_output = Path("data/processed/included_kev_nvd_analysis.csv")
analysis.to_csv(analysis_output, index=False)

print("\n=== NVD-enriched analysis sample ===")
print("Analysis sample:", len(analysis))
print("CVSS v3.1 scores present:", analysis["cvss31_score"].notna().sum())
print("CVSS v3.1 score sources:")
print(analysis["cvss31_source_type"].value_counts(dropna=False).to_string())
specific_cwes = analysis["cwe_ids"].fillna("").str.contains(r"\bCWE-\d+\b", regex=True)
print("Records with a specific CWE ID:", specific_cwes.sum())
print("CVSS v3.1 severity counts:")
print(analysis["cvss31_severity"].value_counts(dropna=False).to_string())

delays = analysis["kev_listing_delay_days"].dropna()

if not delays.empty:
    print("\n=== NVD publication to KEV listing delay (calendar days) ===")
    print("Median:", delays.median())
    print("IQR:", delays.quantile(0.75) - delays.quantile(0.25))
    print("Range:", delays.min(), "to", delays.max())
    before_2021 = analysis["nvd_published_date"].lt("2021-01-01")
    long_delays = analysis.loc[analysis["kev_listing_delay_days"].ge(365)]
    print("NVD publication dates before 2021:", before_2021.sum())
    print("\nIntervals of at least 365 days by product group:")
    print(long_delays["product_group"].value_counts().sort_index().to_string())

boundary_id = "CVE-2015-7450"
boundary = analysis.loc[analysis["cveID"].eq(boundary_id)]

if len(boundary) > 1:
    raise ValueError(f"Expected at most one {boundary_id}; found {len(boundary)}.")

if not boundary.empty:
    sensitivity = analysis.loc[~analysis["cveID"].eq(boundary_id)]
    sensitivity_delays = sensitivity["kev_listing_delay_days"].dropna()
    virtualization_delays = sensitivity.loc[
        sensitivity["product_group"].eq("Virtualization"), "kev_listing_delay_days"
    ].dropna()

    print(f"\n=== Sensitivity check: excluding {boundary_id} ===")
    print(
        "Overall n/median/IQR:",
        len(sensitivity_delays),
        sensitivity_delays.median(),
        sensitivity_delays.quantile(0.75) - sensitivity_delays.quantile(0.25),
    )
    print(
        "Virtualization n/median/Q1/Q3:",
        len(virtualization_delays),
        virtualization_delays.median(),
        virtualization_delays.quantile(0.25),
        virtualization_delays.quantile(0.75),
    )

group_rows = []

for product_group, subset in analysis.groupby("product_group", sort=True):
    group_delays = subset["kev_listing_delay_days"].dropna()
    scored = subset["cvss31_score"].notna().sum()
    critical = subset["cvss31_severity"].eq("CRITICAL").sum()
    high = subset["cvss31_severity"].eq("HIGH").sum()
    q1 = group_delays.quantile(0.25) if not group_delays.empty else None
    q3 = group_delays.quantile(0.75) if not group_delays.empty else None
    group_rows.append(
        {
            "product_group": product_group,
            "cve_count": len(subset),
            "cvss_scores": scored,
            "critical": critical,
            "high": high,
            "medium": subset["cvss31_severity"].eq("MEDIUM").sum(),
            "low": subset["cvss31_severity"].eq("LOW").sum(),
            "critical_high_pct_of_scored": round((critical + high) * 100 / scored, 1)
            if scored
            else None,
            "median_listing_delay_days": group_delays.median()
            if not group_delays.empty
            else None,
            "q1_listing_delay_days": q1,
            "q3_listing_delay_days": q3,
            "iqr_listing_delay_days": q3 - q1
            if q1 is not None and q3 is not None
            else None,
        }
    )

group_summary = pd.DataFrame(group_rows)

if group_summary["cve_count"].sum() != len(analysis):
    raise ValueError("Product-group summary does not cover every included CVE.")

group_output = Path("data/processed/product_group_summary.csv")
group_summary.to_csv(group_output, index=False)
print("\n=== Results by product group ===")
print(group_summary.to_string(index=False))
print("Saved product-group summary:", group_output)

cwe_values = (
    analysis["cwe_ids"].fillna("").astype(str).str.split(";").explode().tolist()
)
cwe_counts = Counter(
    cwe
    for cwe in cwe_values
    if cwe.startswith("CWE-") and cwe not in {"NVD-CWE-noinfo", "NVD-CWE-Other"}
)

print("\n=== Most frequent specific CWE IDs (a CVE may have multiple) ===")

for cwe, count in cwe_counts.most_common(10):
    print(f"{cwe}: {count}")

print("Saved analysis table:", analysis_output)

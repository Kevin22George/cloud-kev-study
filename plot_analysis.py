from collections import Counter
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd

analysis_file = Path("data/processed/included_kev_nvd_analysis.csv")
groups_file = Path("data/processed/product_group_summary.csv")
analysis = pd.read_csv(analysis_file)
groups = pd.read_csv(groups_file)
output = Path("outputs/figures")
output.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})

severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
severity = (
    analysis["cvss31_severity"].value_counts().reindex(severity_order, fill_value=0)
)

fig, ax = plt.subplots(figsize=(7, 4.5))
severity_counts = severity.to_numpy(dtype=int)
bars = ax.bar(
    severity.index.to_numpy(dtype=str),
    severity_counts,
    color=["#a83232", "#e47c26", "#e3bd43", "#4b8b6b"],
)

ax.bar_label(bars, padding=3)
ax.set(title="CVSS v3.1 severity in the selected KEV sample", ylabel="CVE count")
ax.set_ylim(0, max(severity_counts) * 1.18)
fig.tight_layout()
fig.savefig(output / "cvss_severity.png", dpi=300)
plt.close(fig)

groups = groups.sort_values("median_listing_delay_days")
fig, ax = plt.subplots(figsize=(9, 5.5))
q1 = groups["q1_listing_delay_days"].to_numpy(dtype=float)
q3 = groups["q3_listing_delay_days"].to_numpy(dtype=float)
medians = groups["median_listing_delay_days"].to_numpy(dtype=float)

for y in range(len(groups)):
    ax.plot(
        [float(q1[y]), float(q3[y])],
        [y, y],
        color="#8bb6c8",
        linewidth=5,
        solid_capstyle="round",
    )
    ax.scatter(float(medians[y]), y, color="#173f5f", s=55, zorder=3)

ax.set_yticks(range(len(groups)), groups["product_group"])
ax.set_xlabel("Calendar days from NVD publication to CISA KEV addition")
ax.set_title("KEV listing delay by product group (median and interquartile range)")
ax.grid(axis="x", alpha=0.25)
fig.tight_layout()
fig.savefig(output / "listing_delay_by_group.png", dpi=300)
plt.close(fig)

cwe_values = analysis["cwe_ids"].fillna("").astype(str).str.split(";").explode()
cwe_counts = Counter(
    value
    for value in cwe_values
    if value.startswith("CWE-") and value not in {"NVD-CWE-noinfo", "NVD-CWE-Other"}
)

top_cwes = cwe_counts.most_common(10)
labels, counts = zip(*reversed(top_cwes))
labels = [str(label) for label in labels]
counts = [int(count) for count in counts]
fig, ax = plt.subplots(figsize=(7, 5.5))
bars = ax.barh(labels, counts, color="#4c7899")
ax.bar_label(bars, padding=3)
ax.set(title="Most frequent specific CWE identifiers", xlabel="CVE occurrences")
ax.set_xlim(0, max(counts) * 1.2)
fig.tight_layout()
fig.savefig(output / "top_cwe.png", dpi=300)
plt.close(fig)

print("\n=== Figure inputs ===")
print(analysis_file)
print(groups_file)
print("\n=== Saved figures ===")

for path in sorted(output.glob("*.png")):
    print(path)

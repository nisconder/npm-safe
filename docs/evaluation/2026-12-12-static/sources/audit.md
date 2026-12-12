# A13 — Public Source & Applicability Boundary Audit: Figshare 31869370 / arXiv:2603.27549

> **Scope & Policy**: Audit based strictly on public text and official metadata (`https://doi.org/10.6084/m9.figshare.31869370`, `https://api.figshare.com/v2/articles/31869370`, file `65055888` API metadata, and `https://arxiv.org/abs/2603.27549` / `https://arxiv.org/html/2603.27549`). No samples, zip archives, attack code, or operational details were downloaded, inspected, or included.

## 1. Public Identifiers, Links & Dates
- **Paper**: *How Effective Are NPM Malicious Package Detectors? A Large-Scale Empirical Study* (Wenbo Guo et al., ASE '26, Oct 12–16, 2026, DOI `10.1145/3832783.3837427`).
  - Public abstract: `https://arxiv.org/abs/2603.27549`
  - Public HTML text (`v3`): `https://arxiv.org/html/2603.27549`
  - Submission history (UTC): `v1` `2026-03-29T07:04:31Z`, `v2` `2026-08-05T07:16:02Z`, `v3` `2026-11-20T08:05:09Z`.
- **Figshare Resource**:
  - DOI link: `https://doi.org/10.6084/m9.figshare.31869370` (resolves to `https://figshare.com/articles/online_resource/NPM_Malicious_Package_Study/31869370`; HTML returned HTTP 202 WAF challenge; paper references cite `Accessed: 2026-03-27`).
  - Official API metadata: `https://api.figshare.com/v2/articles/31869370` (`HTTP 200`, version `6`, DOI `10.6084/m9.figshare.31869370.v6`, `created_date`/`published_date` `2026-08-01T14:54:22Z`, `modified_date` `2026-08-01T14:54:33Z`, total `size` `11,370,463,451` bytes, `license` `null` on API vs `CC Zero` / `cc-license: by` on arXiv HTML).
- **File `id 65055888` Official Metadata** (`https://api.figshare.com/v2/articles/31869370/files/65055888`):
  - `id`: `65055888` | `name`: `NPMStudy.zip` | `size`: `3,100,552,211` bytes (~`2.89 GiB`) | `mimetype`: `application/zip`
  - `supplied_md5` = `computed_md5`: `8ca148bad7e184f3672b39814a9f59d5` | `is_link_only`: `false` | `downloaded`: **false**
  - Note: Article `31869370` hosts **four** files all named `NPMStudy.zip` (`63179326` [87.89 MB], `63260731` [3.37 GB], `65055888` [3.10 GB], `66774704` [4.82 GB]) with no per-file manifest in Figshare API metadata.

## 2. Itemized Author Statements
1. **Malicious dataset size & provenance (§3.1.1, Table 2)**: `6,420` malicious versions across `4,286` unique packages, derived from `9,551` raw versions: 5 academic datasets (`2020–2024`: BKC `2,113`, DONAPI `1,159`, DataDog `935`, MalOSS `567`, Maltracker `230` = `5,004`) plus `4,547` advisory versions named in OSV/Snyk and recovered from downstream mirrors.
2. **Preprocessing & manual maliciousness verification (§3.2)**: Removed `262` duplicates and `1,502` `0.0.1-security` placeholders (`7,787` remaining). Three PhD security experts independently reviewed GuardDog and OSSGadget flagged locations (`~287` expert-hours, `>= 2/3` agreement, `97.4%` consensus, pairwise Cohen's $\kappa = 0.78$), removing `1,367` false positives to obtain `6,420` versions.
3. **Behavioral & evasion labeling (§3.3, §4.3.2, Table 3, Table 6)**: Behavior taxonomy (`11` categories) is **semi-automated**, not purely manual: GuardDog + OSSGadget localized `6,352` packages (`68` packages `1.06%` manually analyzed); GPT-4.1 (`temp=0, top-p=0.3`) extracted `17,285` contexts (`5,699` deduplicated) and generated structured summaries; Sentence-BERT (`all-mpnet-base-v2`) + UMAP + K-Means clustered summaries; 3 experts consolidated clusters (`84.2%` initial agreement). 500-sample validation yielded `97.2%` extraction accuracy and `97.0%` summary accuracy. Also annotated `8` evasion categories.
4. **Benign controls (§3.1.2, §6)**: Collected `7,288` packages from the official npm registry by **monthly download count** (latest version each) and checked against OSV and Snyk that none was a known malicious package.
5. **Collection & package timeframe (§4.3, Table 2, Table 6, §6)**: Registry timestamps collected for `6,149` packages; `95.7%` reported in `2021–2025` (Table 2 lists `"Ours"` Year as `2025`; Table 6 counts: `2020` `249`, `2021` `817`, `2022` `1,596`, `2023` `1,704`, `2024–25` `1,622`). Reference access dates span `2025-07-08` and `2026-03-10`/`2026-03-27`.

## 3. Unconfirmed Information (Not Verifiable Without Archive Inspection or Missing From Text)
- Which of the four identically named `NPMStudy.zip` files (including `65055888`) stores labels, source tarballs, behavioral annotations, or benign packages.
- Post-filtering source split of the final `6,420` malicious versions across each of the 5 academic datasets vs OSV/Snyk mirrors.
- Exact downstream mirror endpoints, exact OSV/Snyk retrieval cutoff dates in 2025, and exact download-rank/date cutoffs for the `7,288` benign packages.
- Quantitative discrepancy in §4.3: paper text prints `"6,149 of 6,420 packages (98.5%)"`, whereas `6,149 / 6,420 = 95.78%` (and Table 6 era totals sum to `5,988`), with `271` packages lacking registry timestamps.
- Degree of overlap between IntelGuard's precedent knowledge base / GuardDog rules and the historical evaluation advisories.
- Licensing discrepancy (`license: null` in Figshare API vs `CC Zero` / `cc-license: by` on arXiv HTML).

## 4. Estimation Limitations & Data Biases
- **Disclosure & mirror survivorship bias**: Only benchmarked academic malware (`2020–2024`) and already-disclosed OSV/Snyk packages surviving on mirrors appear; unindexed or purged packages are omitted.
- **Static-localization anchor bias**: §3.2 expert verification examined GuardDog/OSSGadget-flagged locations rather than whole-package audits for flagged packages.
- **Construct & LLM/clustering sensitivity (§6)**: Behavior categories reflect GPT-4.1 extraction/summary approximations (`2.8%` / `3.0%` sample error) and UMAP/K-Means choices; evasion labels overlap subjectively.
- **Payload reuse / campaign skew (§3.3)**: `17,285` contexts deduplicate to `5,699` unique contexts, confirming heavy typosquatting payload duplication across the `4,286` package names / `6,420` versions.
- **Extreme benign popularity bias (§3.1.2, §6)**: Evaluating only top monthly-downloaded packages (latest version) excludes the low-download long tail and newly published packages.

## 5. Negative Control & Independent Family Annotation Checks
- **Complete Negative Control (`完整阴性对照`)**: **No.** The `7,288` benign controls only sample top-downloaded latest packages, were not manually audited (only checked against OSV/Snyk), and are not matched to real-world ingestion distributions (long-tail packages, install-hook prevalence, CLI-bin prevalence, or publication windows).
- **Independent Family Annotations (`独立家族标注`)**: **No.** Only unique package names (`4,286`), deduplicated code contexts (`5,699`), `11` LLM-clustered functional behavior categories, and `8` evasion categories exist—no independent malware family, threat-actor, or campaign ID taxonomy is present.

## 6. Standalone Assessment: Sufficiency for Prospective Detection Rate (`单列是否足以支持前瞻性检出率`)
**Verdict: NO — This dataset alone is INSUFFICIENT to support prospective detection rate claims (`不足以支持前瞻性检出率`).**

1. **Retrospective vs Prospective mismatch**: Constructed from `2020–2024` academic benchmarks and previously disclosed OSV/Snyk advisories (`<= 2025`), not a pre-disclosure prospective stream of newly published packages.
2. **Uncontrolled family/campaign replication**: Absence of independent family/campaign labels allows high-volume typosquatting/payload-reuse campaigns to inflate version-level recall without bounding detection rate on unseen attack families.
3. **Uncalibrated false positives**: Top-downloaded benign controls exclude newly published / long-tail packages, so false-positive and precision estimates cannot generalize to prospective registry scanning.
4. **Heterogeneous detector knowledge cutoffs**: Tools evaluated across `2020–2025` have varying rule/training/KB cutoffs (`2020–2026`), mixing post-disclosure precedent recall with genuine prospective generalization.
5. **Opaque archive partitioning**: Without downloading the multi-gigabyte `NPMStudy.zip` archives (such as `65055888`), public metadata cannot verify per-archive integrity splits or contamination exclusions.

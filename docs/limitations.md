# Limitations

Updated every milestone. At M0:

* **Foundation only.** The stack, configuration, probes, logging, redaction and the least-privilege database role exist. Accounts, workspaces and every risk and control feature arrive in M1–M8.
* **Local deployment only.** Plain HTTP on 127.0.0.1, one host, no TLS. It is not designed or tested for internet exposure.
* **Synthetic data only.** Demo data will be labelled everywhere. No real organisation's risks or evidence belong in this tool's demo or CI.
* **Not a certification or audit tool.** Framework mappings will be indicative only (ADR-009). ControlRoom makes no compliance claims.
* **No antivirus scanning** of evidence (planned scope, PLAN §0). Files will be stored and served as opaque bytes behind a type allowlist.
* **Ratings are ordinal judgements, not probabilities** (ADR-006). No quantitative risk (FAIR, loss estimates) is in scope.
* **The database image runs `apk upgrade` at build time**, so builds on different days can include newer Alpine packages. The base image is digest-pinned and Trivy gates every CI build.

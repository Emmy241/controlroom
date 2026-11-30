# ADR-003: A private evidence store, screened uploads and checksums as integrity support

Status: Accepted (M0 design in PLAN §1.1 and §1.4), implemented in M4 (2026-11-30).

## Context

Evidence is what makes an assurance claim checkable, so it has to be trustworthy enough to rely on. It is also an attack surface: an upload is untrusted bytes from a user, and a download is served from ControlRoom's own origin.

The SPEC and PLAN require:
* required metadata;
* restricted uploads and safe storage;
* checksum verification, documented as integrity support and not proof of authenticity;
* freshness.

## Decision

**Storage.**
* An `EvidenceStore` protocol with one implementation, `LocalFsEvidenceStore`, over a directory: `/data/evidence` on the `evidence-data` volume.
* **Only the `api` container mounts it.** nginx has no access, so a file can be reached only through the authorised, audited download route. CI checks the container mounts.
* **Storage keys are random UUIDs** (32 hex characters, validated before any path is built). A client filename is never used in a path: it is reduced to a safe display name (last path segment, NFKC-normalised, control and unusual characters replaced, NUL rejected) and stored as metadata only.

**Uploads** are the raw request body (`application/octet-stream`), with the filename as a query parameter.
* The server reads the stream itself, so the **10 MiB cap holds with or without a Content-Length**:
  * a declared size over the cap is refused before reading;
  * a chunked body is refused the moment it passes the cap.
* nginx allows 11 MB on that one route only and streams the body through (`proxy_request_buffering off`). Every other API body stays at 256 KB.
* There is no multipart parser in the path.
* The upload is written to a private temporary file (`O_EXCL`, mode 0600) while its SHA-256 is computed and its content screened.
* Only an accepted file is moved to its final key, and its database row commits after that. If the database step fails, the file is removed again.

**Screening** is an allowlist: PDF, PNG, JPEG, TXT, CSV and JSON. The extension and the content must agree:
* **Binary types:** checked by their magic bytes.
* **Text types:** must be valid UTF-8 with no NUL bytes, and must not start with HTML, SVG or XML markup.
* **JSON:** must also parse, at most 64 levels deep.
* **Archives:** any file carrying a ZIP end-of-central-directory record in its tail is refused. That is how PDF-, PNG- or JPEG-ZIP polyglots work.
* Office formats, SVG, HTML and archives are out of scope (PLAN Q5).

Rejection messages never echo the content or the filename.

**Downloads** are always attachments that a browser will not render:
* `Content-Disposition: attachment` with the sanitised name;
* `X-Content-Type-Options: nosniff`;
* `Content-Security-Policy: default-src 'none'; sandbox`;
* `Cache-Control: no-store`;
* a fixed `Content-Type` taken from the stored, validated type.

**Restricted evidence** (`confidentiality = restricted`):
* **Downloads:** need `evidence.restricted_read`, which assessors and owners hold. Viewers and contributors see the metadata but not the filename.
* **Relabelling:** lowering the label also needs that permission. Otherwise a contributor could relabel a restricted file and then download it.
* **Audit:** every download is audited.

**Versions and verification.**
* `evidence_versions` are immutable, through an append-only trigger and runtime grants (ADR-004). A new file is always a new version, and the current version is the latest one.
* A **metadata-only** version records an attestation without a file: a note of at least 20 characters, with no key and no hash.
* "Verify checksum" recomputes the SHA-256 from storage and appends `match`, `mismatch` or `missing` to the append-only `evidence_verifications`.
  * A version whose latest result is not a match shows **Integrity check failed**.
  * A failure is audited with outcome `failure`.
  * M5 flags any assessment that relied on such a version.

**Integrity, not authenticity.** A matching SHA-256 shows that the stored bytes have not changed since upload. It says nothing about who produced the file, whether it is genuine, or when it was created:
* there is no signing;
* there is no trusted timestamp;
* a person with write access to the volume and to the database could replace both the file and its recorded hash. The append-only trigger and the runtime role make the second step hard for the application, not impossible for a database owner.

The UI shows this note next to every version.

**Freshness.**
* It is derived at read time from `review_by` and is never stored.
* "Today" is the date in the workspace's IANA timezone (`workspaces.timezone`, default UTC).
* The states:
  * `expired` once the review date has passed (it is still valid on the day itself);
  * `due_soon` with 30 days or fewer left;
  * otherwise `current`.

**Audit.** Audit details hold:
* IDs, the reference and version numbers;
* sha256, size and media type;
* the confidentiality label and the fields changed.

They never hold file content, filenames or notes.

## Consequences

* **Integrity is visible:** an evidence swap behind a record is detectable on demand (`test_evidence_integrity.py`). It is not detected continuously: there is no scheduler (ADR-001), so verification runs when someone presses the button. M5 adds a check when evidence is bound to a test.
* **Scale:** a single-node, local-volume store. An S3-compatible backend could implement the same protocol later; it is out of scope.
* **No antivirus scanning, preview, OCR or parsing beyond the screening above.** Files are opaque bytes served as attachments (limitations).
* **Deletion** follows ADR-007 and removes the files after the rows commit. A crash in between leaves unreachable files, never rows pointing at nothing.
* **Tests:**
  * `test_evidence_metadata.py`, `test_upload_limits.py` and `test_download_headers.py`;
  * `test_evidence_integrity.py`, `test_evidence_delete.py` and `test_canary_evidence_absent.py`;
  * `test_evidence_domain.py` (freshness boundaries and timezones, filenames, screening and polyglots);
  * the authorisation matrix;
  * CI live checks through nginx: mounts, a 413 at 10 MiB + 1, inert download headers and a canary absent from container logs.

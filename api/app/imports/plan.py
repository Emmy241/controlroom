"""What an import would change (M8, PLAN §5.2). Pure: the file's findings against what the
workspace already holds for that tool.

Matching is on `(workspace, tool, key)`. The categories:
* `new`: an open finding whose key is unknown; it will be created;
* `updated`: a known finding whose status or content changed (other than resolving);
* `unchanged`: a known finding exactly as before;
* `resolved`: a known finding that the file *re-tested* and that now passes (`resolved`);
* `not_retested`: a known open finding that this file did not re-test (absent, or marked
  `not_retested`). It is never assumed fixed;
* `ignored`: an unknown key the file reports as resolved or not re-tested. There is nothing
  to record: it was never seen open.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

CATEGORIES = ("new", "updated", "unchanged", "resolved", "not_retested", "ignored")
CONTENT_FIELDS = (
    "rule_id",
    "rule_version",
    "title",
    "severity",
    "confidence",
    "observed",
    "inference",
    "impact",
    "remediation",
    "verification",
)


def content_hash(finding: Mapping[str, Any]) -> str:
    hint = finding.get("asset_hint") or {}
    payload = {
        **{k: finding.get(k, "") for k in CONTENT_FIELDS},
        "asset": [hint.get("type"), hint.get("identifier"), hint.get("display", "")],
        "framework_hints": sorted(finding.get("framework_hints") or []),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


@dataclass(frozen=True)
class Known:
    status: str
    content: str  # content_hash of the stored finding


@dataclass
class Plan:
    by_key: dict[str, str] = field(default_factory=dict)  # key -> category
    absent: list[str] = field(default_factory=list)  # known open keys missing from the file

    @property
    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(CATEGORIES, 0)
        for category in self.by_key.values():
            out[category] += 1
        out["not_retested"] += len(self.absent)
        return out


class DuplicateKeyError(ValueError):
    pass


def classify(incoming: Sequence[Mapping[str, Any]], known: Mapping[str, Known]) -> Plan:
    plan = Plan()
    seen: set[str] = set()
    for f in incoming:
        key, status = str(f["key"]), str(f["status"])
        if key in seen:
            raise DuplicateKeyError(key)
        seen.add(key)
        before = known.get(key)
        if before is None:
            plan.by_key[key] = "new" if status == "open" else "ignored"
        elif status == "resolved":
            plan.by_key[key] = "unchanged" if before.status == "resolved" else "resolved"
        elif status == "not_retested":
            plan.by_key[key] = "unchanged" if before.status == "not_retested" else "not_retested"
        elif before.status != "open" or before.content != content_hash(f):
            plan.by_key[key] = "updated"
        else:
            plan.by_key[key] = "unchanged"
    plan.absent = sorted(k for k, v in known.items() if k not in seen and v.status == "open")
    return plan

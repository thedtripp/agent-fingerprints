#!/usr/bin/env python3
"""Validate data/agents.json against schema/agent.schema.json.

Checks, per the spec's CI gates (section 9):
  1. The schema is itself a valid JSON Schema (draft 2020-12).
  2. Every record in data/agents.json validates against the schema.
  3. Every user_agents pattern compiles as a regex and matches each of
     its own samples.
  4. Record ids are unique and every record has at least one source.

Usage: python3 tools/validate.py
Exit code 0 = all checks pass, 1 = failures (printed to stdout).
"""

import json
import re
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "schema" / "agent.schema.json"
DATA_PATH = ROOT / "data" / "agents.json"


def main() -> int:
    schema = json.loads(SCHEMA_PATH.read_text())
    records = json.loads(DATA_PATH.read_text())

    failures = []

    # 1. Schema validity
    try:
        Draft202012Validator.check_schema(schema)
        print("schema: valid JSON Schema (draft 2020-12)")
    except Exception as exc:  # jsonschema.SchemaError
        failures.append(f"schema invalid: {exc}")
        print(f"schema: INVALID ({exc})")
        return 1

    if not isinstance(records, list):
        print("data: agents.json is not a JSON array")
        return 1

    validator = Draft202012Validator(schema)

    # 2-4. Per-record checks
    seen_ids = set()
    for record in records:
        rid = record.get("id", "<missing id>")

        if rid in seen_ids:
            failures.append(f"{rid}: duplicate id")
        seen_ids.add(rid)

        errors = sorted(validator.iter_errors(record), key=lambda e: list(e.path))
        for err in errors:
            path = ".".join(str(p) for p in err.path) or "<root>"
            failures.append(f"{rid}: schema error at {path}: {err.message}")

        if not record.get("sources"):
            failures.append(f"{rid}: no sources")

        identity = record.get("identity") or {}
        for ua in identity.get("user_agents") or []:
            pattern = ua.get("pattern", "")
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                failures.append(f"{rid}: pattern does not compile: {pattern!r} ({exc})")
                continue
            for sample in ua.get("samples") or []:
                if not compiled.search(sample):
                    failures.append(
                        f"{rid}: pattern {pattern!r} does not match its sample {sample!r}"
                    )

    print(f"records: {len(records)}")
    if failures:
        print(f"FAIL ({len(failures)} problem(s)):")
        for failure in failures:
            print(f"  - {failure}")
        return 1

    print("validation: PASS (schema, all records, regex compile + sample match, unique ids, sources)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

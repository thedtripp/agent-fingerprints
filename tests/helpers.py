"""Shared test setup: put tools/ on the path and copy the real dataset to a temp root."""
import copy
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))


def load_records():
    return json.loads((ROOT / "data" / "agents.json").read_text())


def dump(records):
    return json.dumps(records, indent=2, sort_keys=True) + "\n"


class TempRepo:
    """A throwaway copy of schema/ and data/ that a test may corrupt freely."""

    def __enter__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        shutil.copytree(ROOT / "schema", self.root / "schema")
        shutil.copytree(ROOT / "data", self.root / "data")
        return self

    def __exit__(self, *exc):
        self._tmp.cleanup()

    def records(self):
        return json.loads((self.root / "data" / "agents.json").read_text())

    def write(self, records):
        (self.root / "data" / "agents.json").write_text(dump(records))


def record(rid):
    return copy.deepcopy(next(r for r in load_records() if r["id"] == rid))

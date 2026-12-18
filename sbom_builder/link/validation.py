"""Map report schema, reusing the core's pinned offline validation registry."""
from functools import lru_cache
from pathlib import Path

import jsonschema

from ..ledger import read_json
from ..validation import _validate


@lru_cache(maxsize=1)
def report_schema():
    schema = read_json(Path(__file__).parent / "schemas/link-map-report.schema.json")
    jsonschema.Draft202012Validator.check_schema(schema)
    return schema


def validate_link_report(report):
    _validate(report, report_schema())

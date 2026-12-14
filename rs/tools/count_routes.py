#!/usr/bin/env python3
"""Canonical route-registration cross-check: counts s.handle(...) registrations
resolved by rs/tools/extract_contracts.py (routes.json). Grep metrics on .Get( are
contaminated by Header.Get/Query.Get and are NOT canonical."""
import json, pathlib
r = json.loads((pathlib.Path(__file__).resolve().parents[1] / "contracts" / "routes.json").read_text())
print(r["count"])

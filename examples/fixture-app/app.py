#!/usr/bin/env python3
"""Intentionally tiny fixture application."""
import argparse
import json

p = argparse.ArgumentParser()
p.add_argument("--count", action="store_true")
p.add_argument("--json", action="store_true")
a = p.parse_args()
widgets = ["blue", "green"]
print(json.dumps({"widgets": len(widgets)}) if a.json else len(widgets))

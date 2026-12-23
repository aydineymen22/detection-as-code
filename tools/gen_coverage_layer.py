#!/usr/bin/env python3
"""Generate a MITRE ATT&CK Navigator v4.5 layer JSON from local Sigma rules."""

from __future__ import annotations

import argparse
import glob
import json
from pathlib import Path

import yaml


def build_layer(rules_dir: Path, output_path: Path, name: str) -> dict:
    counts: dict[str, list[str]] = {}
    rule_files = sorted(glob.glob(str(rules_dir / "**" / "*.yml"), recursive=True))

    for path in rule_files:
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        if not isinstance(doc, dict):
            continue
        title = doc.get("title", Path(path).stem)
        for tag in doc.get("tags", []):
            if not isinstance(tag, str) or not tag.startswith("attack."):
                continue
            rest = tag[len("attack.") :]
            if rest[:1] == "t" and rest[1:2].isdigit():
                tid = rest.upper()
                counts.setdefault(tid, []).append(title)

    max_count = max((len(v) for v in counts.values()), default=1)
    techniques = [
        {
            "techniqueID": tid,
            "score": len(titles),
            "comment": f"{len(titles)} rule(s): " + "; ".join(titles),
            "enabled": True,
        }
        for tid, titles in sorted(counts.items())
    ]

    layer = {
        "name": name,
        "versions": {"layer": "4.5", "attack": "15", "navigator": "4.9.5"},
        "domain": "enterprise-attack",
        "description": f"Auto-generated from {len(rule_files)} Sigma rule(s) in {rules_dir.as_posix()}/",
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffffff", "#66b1ff", "#0b5cad"],
            "minValue": 0,
            "maxValue": max_count,
        },
        "legendItems": [
            {"label": "1 rule", "color": "#66b1ff"},
            {"label": f"{max_count}+ rules", "color": "#0b5cad"},
        ],
    }

    output_path.write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8")
    return layer


def main() -> None:
    parser = argparse.ArgumentParser(description="Build ATT&CK Navigator layer from Sigma rules.")
    parser.add_argument("--rules", type=Path, default=Path("rules"), help="Sigma rules directory")
    parser.add_argument("--out", type=Path, default=Path("coverage.layer.json"), help="Output layer JSON path")
    parser.add_argument("--name", default="P3 Detection-as-Code Coverage", help="Layer display name")
    args = parser.parse_args()

    layer = build_layer(args.rules, args.out, args.name)
    print(f"{len(layer['techniques'])} ATT&CK techniques covered -> {args.out}")


if __name__ == "__main__":
    main()

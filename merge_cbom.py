#!/usr/bin/env python3
"""Merge CycloneDX CBOM files from multiple scanners into one deduped inventory.

Dedup key: cryptographic-asset components are matched on their cryptoProperties
(algorithm primitive/curve/key size, certificate subject/issuer, protocol type/version,
etc.) regardless of which tool found them or where. Every source location that
contributed to a merged entry is kept under evidence.occurrences with a
cbom-scanner:tool property, so provenance is never lost.
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone

CRYPTO_ASSET_TYPE = "cryptographic-asset"


def load_bom(path):
    with open(path) as f:
        return json.load(f)


def iter_crypto_components(components):
    for comp in components or []:
        if comp.get("type") == CRYPTO_ASSET_TYPE:
            yield comp
        if comp.get("components"):
            yield from iter_crypto_components(comp["components"])


def fingerprint(comp):
    cp = comp.get("cryptoProperties", {}) or {}
    asset_type = cp.get("assetType", "unknown")
    key_parts = [asset_type]

    if asset_type == "algorithm":
        alg = cp.get("algorithmProperties", {}) or {}
        key_parts += [
            alg.get("primitive", ""),
            alg.get("parameterSetIdentifier", ""),
            alg.get("curve", ""),
            alg.get("executionEnvironment", ""),
            alg.get("implementationPlatform", ""),
            ",".join(sorted(alg.get("cryptoFunctions", []) or [])),
            cp.get("oid", ""),
        ]
    elif asset_type == "certificate":
        cert = cp.get("certificateProperties", {}) or {}
        key_parts += [
            cert.get("subjectName", ""),
            cert.get("issuerName", ""),
            cert.get("certificateSerialNumber", ""),
            cert.get("signatureAlgorithmRef", ""),
        ]
    elif asset_type == "protocol":
        proto = cp.get("protocolProperties", {}) or {}
        key_parts += [proto.get("type", ""), proto.get("version", "")]
    elif asset_type == "related-crypto-material":
        rel = cp.get("relatedCryptoMaterialProperties", {}) or {}
        key_parts += [rel.get("type", ""), rel.get("algorithmRef", ""), rel.get("size", "")]

    if not any(key_parts[1:]):
        key_parts.append(comp.get("name", ""))

    raw = "|".join(str(p) for p in key_parts).lower()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def occurrence_records(comp):
    occurrences = (comp.get("evidence", {}) or {}).get("occurrences", []) or []
    records = []
    for o in occurrences:
        loc = o.get("location")
        if not loc:
            continue
        records.append({
            "location": loc,
            "line": o.get("line"),
            "additionalContext": o.get("additionalContext"),
            "symbol": o.get("symbol"),
        })
    return records


def merge(inputs):
    merged = {}
    raw_count = 0

    for tool_name, path in inputs:
        try:
            bom = load_bom(path)
        except FileNotFoundError:
            print(f"warning: {path} not found, skipping {tool_name}", file=sys.stderr)
            continue
        except json.JSONDecodeError as e:
            print(f"warning: {path} is not valid JSON ({e}), skipping {tool_name}", file=sys.stderr)
            continue

        for comp in iter_crypto_components(bom.get("components", [])):
            raw_count += 1
            fp = fingerprint(comp)
            records = occurrence_records(comp)

            entry = merged.setdefault(fp, {
                "bom-ref": f"cbom-scanner:{fp}",
                "type": CRYPTO_ASSET_TYPE,
                "name": comp.get("name", "unknown"),
                "cryptoProperties": comp.get("cryptoProperties", {}),
                "_sources": {},
            })
            bucket = entry["_sources"].setdefault(tool_name, {})
            if records:
                for r in records:
                    bucket[(r["location"], r["line"])] = r
            else:
                bucket.setdefault(("(no location reported)", None), {
                    "location": "(no location reported)", "line": None,
                    "additionalContext": None, "symbol": None,
                })

    components = []
    for entry in merged.values():
        sources = entry.pop("_sources")
        entry["properties"] = [
            {"name": "cbom-scanner:foundBy", "value": ",".join(sorted(sources))},
        ]
        occurrences = []
        for tool_name, records in sources.items():
            for key in sorted(records, key=lambda k: (k[0], k[1] if k[1] is not None else -1)):
                r = records[key]
                occ = {"location": r["location"]}
                if r.get("line") is not None:
                    occ["line"] = r["line"]
                if r.get("additionalContext"):
                    occ["additionalContext"] = r["additionalContext"]
                if r.get("symbol"):
                    occ["symbol"] = r["symbol"]
                occ["properties"] = [{"name": "cbom-scanner:tool", "value": tool_name}]
                occurrences.append(occ)
        if occurrences:
            entry["evidence"] = {"occurrences": occurrences}
        components.append(entry)

    return components, raw_count, len(merged)


def build_bom(components, tools):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": (
                    [{"type": "application", "name": "cbom-scanner-merge", "version": "1.0.0"}]
                    + [{"type": "application", "name": t} for t in tools]
                )
            },
        },
        "components": components,
    }


def main():
    parser = argparse.ArgumentParser(description="Merge and dedup CycloneDX CBOM files from multiple scanners.")
    parser.add_argument(
        "--input", "-i", action="append", nargs=2, metavar=("TOOL", "PATH"), required=True,
        help="Tool name and path to its CBOM JSON, e.g. -i cdxgen cdxgen-cbom.json. Repeatable.",
    )
    parser.add_argument("--output", "-o", required=True, help="Path to write the merged CBOM JSON.")
    args = parser.parse_args()

    inputs = [(tool, path) for tool, path in args.input]
    components, raw_count, unique_count = merge(inputs)
    tools = sorted({t for t, _ in inputs})
    bom = build_bom(components, tools)

    with open(args.output, "w") as f:
        json.dump(bom, f, indent=2)

    print(f"cbom-scanner: {raw_count} raw cryptographic-asset findings across {len(inputs)} input file(s)")
    print(f"cbom-scanner: {unique_count} unique assets after dedup ({raw_count - unique_count} duplicates merged)")
    print(f"cbom-scanner: wrote {args.output}")


if __name__ == "__main__":
    main()

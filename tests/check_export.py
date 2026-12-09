"""Checks a --cbom and a --sarif file from sslscan, then prints a summary for the shell tests to grep.

usage: python3 tests/check_export.py <cbom file> <sarif file>

The checks cover what the CycloneDX 1.6 and SARIF 2.1.0 schemas require of the fields sslscan writes,
and that every reference points at something.  Exits 1 if any check fails.
"""
import json
import re
import sys

problems = []


def check(condition, what):
    if not condition:
        problems.append(what)


def cbom(path):
    bom = json.load(open(path))
    check(bom.get("bomFormat") == "CycloneDX" and bom.get("specVersion") == "1.6", "not CycloneDX 1.6")
    check(re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", bom.get("serialNumber", "")), "serialNumber is not a v4 UUID URN")
    check(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", bom.get("metadata", {}).get("timestamp", "")), "bad timestamp")
    components = bom.get("components", [])
    refs = [c.get("bom-ref") for c in components]
    check(len(refs) == len(set(refs)), "bom-refs repeat")
    known = set(refs)
    primitives = {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown"}
    for c in components:
        check(c.get("type") == "cryptographic-asset" and c.get("name"), f"{c.get('bom-ref')}: type or name")
        cp = c.get("cryptoProperties", {})
        kind = cp.get("assetType")
        if kind == "algorithm":
            ap = cp["algorithmProperties"]
            check(ap.get("primitive") in primitives, f"{c['bom-ref']}: primitive {ap.get('primitive')}")
            check(ap.get("nistQuantumSecurityLevel", 0) in range(7), f"{c['bom-ref']}: nistQuantumSecurityLevel")
            print("algorithm", c["name"], ap["primitive"], ap.get("nistQuantumSecurityLevel", "-"), ap.get("parameterSetIdentifier", "-"))
        elif kind == "certificate":
            props = cp["certificateProperties"]
            for key in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
                if key in props:
                    check(props[key] in known, f"{c['bom-ref']}: {key} points nowhere")
            print("certificate", c["name"])
        elif kind == "related-crypto-material":
            check(cp["relatedCryptoMaterialProperties"].get("algorithmRef") in known, f"{c['bom-ref']}: algorithmRef points nowhere")
        elif kind == "protocol":
            pp = cp["protocolProperties"]
            check(pp.get("type") in {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"}, f"{c['bom-ref']}: protocol type")
            for ref in pp.get("cryptoRefArray", []):
                check(ref in known, f"{c['bom-ref']}: {ref} points nowhere")
            for suite in pp.get("cipherSuites", []):
                check(all(re.fullmatch(r"0x[0-9A-Fa-f]{2}", i) for i in suite.get("identifiers", [])), f"{c['bom-ref']}: suite identifiers")
            print("protocol", pp["type"], pp.get("version"), c["bom-ref"])
        else:
            check(False, f"{c.get('bom-ref')}: assetType {kind}")


def sarif(path):
    log = json.load(open(path))
    check(log.get("version") == "2.1.0" and len(log.get("runs", [])) == 1, "not one SARIF 2.1.0 run")
    run = log["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
    check(len(rules) == len(run["tool"]["driver"].get("rules", [])), "rules repeat")
    for r in rules.values():
        check(r.get("shortDescription", {}).get("text"), f"rule {r['id']}: no description")
    for r in run.get("results", []):
        check(r.get("ruleId") in rules, f"result {r.get('ruleId')}: no rule")
        check(r.get("level") in {"error", "warning"}, f"result {r.get('ruleId')}: level {r.get('level')}")
        check(r.get("message", {}).get("text"), f"result {r.get('ruleId')}: no message")
        uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        print("result", r["ruleId"], r["level"], uri)


cbom(sys.argv[1])
sarif(sys.argv[2])
for p in problems:
    print("PROBLEM", p)
sys.exit(1 if problems else 0)

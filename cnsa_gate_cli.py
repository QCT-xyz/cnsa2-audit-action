#!/usr/bin/env python3
"""
QuantumCore CNSA-Gate — Zero-Dependency Thin GitHub Action & CI/CD Client
=========================================================================
Contains ZERO proprietary QuantumCore analyzer or cryptographic IP. Collects target source crypto
headers/files and compiled build artifacts, submits them over HTTPS to QuantumCore CNSA-Gate,
writes a GitHub Actions Step Summary markdown scorecard, downloads the ML-DSA-87-signed PDF
Compliance Certificate (when entitled), and enforces PR gating.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

SCAN_EXTS = {".c", ".h", ".cc", ".cpp", ".hpp", ".rs", ".go", ".py", ".ts", ".js"}


def collect_sources(root_dir: Path, max_files: int = 40) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in sorted(root_dir.rglob("*")):
        if len(out) >= max_files:
            break
        if not p.is_file() or p.suffix.lower() not in SCAN_EXTS:
            continue
        if any(part.startswith(".") or part in ("node_modules", "target", "venv", "build", "dist") for part in p.parts):
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if len(txt) <= 120_000:
            out[str(p.relative_to(root_dir))] = txt
    return out


def main() -> int:
    endpoint = os.environ.get("QC_ENDPOINT", "https://cnsa.quantumcoretechnologies.xyz").rstrip("/")
    api_key = os.environ.get("QC_API_KEY", "").strip()
    bin_csv = os.environ.get("QC_BINARIES", "").strip()
    src_dir = Path(os.environ.get("QC_SOURCE_DIR", ".")).resolve()
    fail_strict = os.environ.get("QC_FAIL_STRICT", "true").lower() == "true"
    cert_out = os.environ.get("QC_CERT_OUT", "QuantumCore_CNSA2_Compliance_Certificate.pdf")

    repo_slug = os.environ.get("GITHUB_REPOSITORY", src_dir.name)
    commit_sha = os.environ.get("GITHUB_SHA", "local-build")
    is_pub = os.environ.get("GITHUB_EVENT_NAME") != "" and os.environ.get("QC_REPO_VISIBILITY", "public") == "public"

    binaries = []
    if bin_csv:
        raw_items = [bin_csv] if Path(bin_csv).exists() else [x.strip() for x in bin_csv.replace("\n", ";").split(";") if x.strip()]
        if len(raw_items) == 1 and "," in raw_items[0] and not Path(raw_items[0]).exists():
            raw_items = [x.strip() for x in raw_items[0].split(",") if x.strip()]
        for item in raw_items:
            bp = Path(item)
            if not bp.exists():
                print(f"::error::Binary artifact not found: {bp}", file=sys.stderr)
                return 2
            binaries.append({"name": bp.name, "content_b64": base64.b64encode(bp.read_bytes()).decode("ascii")})

    payload = {
        "repo_slug": repo_slug,
        "commit_sha": commit_sha,
        "is_public_repo": is_pub and not binaries,
        "source_files": collect_sources(src_dir),
        "binaries": binaries,
    }
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req_bytes = json.dumps(payload).encode("utf-8")
    res = None
    for attempt in range(1, 4):
        req = urllib.request.Request(f"{endpoint}/api/v1/audit", data=req_bytes, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=55) as resp:
                res = json.loads(resp.read().decode("utf-8"))
            break
        except urllib.error.HTTPError as exc:
            if exc.code in (502, 503, 504) and attempt < 3:
                time.sleep(1.2 * attempt)
                continue
            err_txt = exc.read().decode("utf-8", errors="ignore")
            print(f"::error::QuantumCore CNSA-Gate HTTP {exc.code}: {err_txt}", file=sys.stderr)
            return 1
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            if attempt < 3:
                time.sleep(1.2 * attempt)
                continue
            print(f"::error::QuantumCore CNSA-Gate connection error: {exc}", file=sys.stderr)
            return 1

    rep = res["report"]
    aid = res["audit_id"]
    verdict = rep["verdict"]
    score = rep["compliance_score"]
    sc = rep["summary_counts"]

    print(f"=== QuantumCore CNSA-Gate Audit {aid} ===")
    print(f"Verdict: {verdict} | Score: {score}/100 | Secret-Path Crypto Int Divisions: {sc['crypto_secret_path_int_divisions']}")
    for f in rep.get("findings", []):
        print(f"  [{f['severity']}] {f['rule_id']}: {f['evidence']}")

    if res.get("certificate_pdf_url"):
        pdf_req = urllib.request.Request(f"{endpoint}{res['certificate_pdf_url']}", method="GET")
        with urllib.request.urlopen(pdf_req, timeout=30) as pr:
            Path(cert_out).write_bytes(pr.read())
        print(f"Saved ML-DSA-87 Signed Compliance Certificate PDF -> {cert_out}")

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"audit_id={aid}\nverdict={verdict}\nscore={score}\n")

    gh_sum = os.environ.get("GITHUB_STEP_SUMMARY")
    if gh_sum:
        with open(gh_sum, "a", encoding="utf-8") as fh:
            fh.write(f"## QuantumCore CNSA-Gate Audit (`{aid}`)\n")
            fh.write(f"- **Verdict:** `{verdict}` (**{score}/100**)\n")
            fh.write(f"- **Instructions Disassembled:** `{sc['total_instructions_audited']:,}` (`{sc['crypto_secret_path_int_divisions']}` secret-path integer divisions)\n")

    if fail_strict and verdict == "NON_COMPLIANT_BLOCKED":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

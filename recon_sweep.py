#!/usr/bin/env python3
"""Authorized HTTP security header posture auditor."""
import argparse
import json
import urllib.request
from datetime import datetime, timezone

REQUIRED_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def audit_url(url: str, timeout: int = 10) -> dict:
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "ReconSweep/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        findings = []
        for h in REQUIRED_HEADERS:
            present = h.lower() in headers
            findings.append({
                "header": h,
                "status": "present" if present else "missing",
                "value": headers.get(h.lower(), ""),
            })
        return {
            "target": url,
            "status_code": resp.status,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "findings": findings,
        }


def to_markdown(result: dict) -> str:
    lines = [
        f"# Security Header Report: {result['target']}",
        f"- Status: {result['status_code']}",
        f"- Checked: {result['checked_at']}",
        "",
        "| Header | Status | Value |",
        "| --- | --- | --- |",
    ]
    for f in result["findings"]:
        val = f["value"].replace("|", "\\|") or "—"
        lines.append(f"| {f['header']} | {f['status'].upper()} | {val} |")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit HTTP security headers.")
    parser.add_argument("url", help="Authorized target URL (https://...)")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--out", help="Optional output file path")
    args = parser.parse_args()

    result = audit_url(args.url)
    output = to_markdown(result) if args.format == "markdown" else json.dumps(result, indent=2)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(output)
        print(f"Saved report to {args.out}")
    else:
        print(output)


if __name__ == "__main__":
    main()

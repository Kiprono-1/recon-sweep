# recon-sweep

Authorized HTTP security header and TLS posture auditing tool that generates clean Markdown and JSON reports.

## Responsible Use
Only scan domains and services you own or have explicit written permission to test.

## Usage
```bash
python3 recon_sweep.py https://example.com --format markdown
python3 recon_sweep.py https://example.com --format json --out report.json
```

## Checks Included
- `Strict-Transport-Security`
- `Content-Security-Policy`
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Referrer-Policy`
- `Permissions-Policy`

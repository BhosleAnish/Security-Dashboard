# VAPT Case Studies: Authentication Bypass & Session Handling

Two sanitized case studies from an authorized, non-destructive web application penetration test (grey-box), following OWASP WSTG, OWASP Top 10 (2021), and CVSS v3.1.

All identifying details — organization name, domains, IP addresses, internal paths, and personal data — have been removed or generalized throughout. Both findings described here were reported to the affected organization and independently reverified as fixed.

## Contents

| Finding | CWE | Severity | File |
|---|---|---|---|
| JWT signature not verified — complete authentication bypass | [CWE-347](https://cwe.mitre.org/data/definitions/347.html) | Critical (CVSS 9.1) | [CWE-347-jwt-signature-verification-bypass.md](./CWE-347-jwt-signature-verification-bypass.md) · [PDF](./CWE-347-jwt-signature-verification-bypass.pdf) |
| Logout did not reliably terminate the session | [CWE-613](https://cwe.mitre.org/data/definitions/613.html) | Medium-High | [CWE-613-insufficient-session-expiration.md](./CWE-613-insufficient-session-expiration.md) · [PDF](./CWE-613-insufficient-session-expiration.pdf) |

> Note: these are bespoke findings in a custom application, not named/versioned public software, so no CVE identifier applies — CWE (the underlying weakness class) is the correct reference here instead.

Each write-up covers: discovery process, proof-of-concept, impact, root cause, confirmed remediation, verification, and methodology takeaways.

## Disclaimer

These describe an authorized, non-destructive penetration test performed with the system owner's permission. No real user data was accessed, modified, or exfiltrated at any point.

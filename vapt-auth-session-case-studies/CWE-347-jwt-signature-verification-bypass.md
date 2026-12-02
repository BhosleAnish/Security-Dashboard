# Case Study: JWT Signature Not Verified — Complete Authentication Bypass (Critical, CVSS 9.1)

**Anish Bhosle | Authorized web application penetration test (grey-box) | OWASP WSTG / OWASP Top 10 (2021) / CVSS v3.1**

---

**Status:** Reported to the affected organization and **confirmed fixed** through a dedicated retest, repeating the exact original exploitation techniques against the live fix. All identifying details — organization name, domains, IP addresses, internal paths, and personal data — have been removed or generalized throughout.

**Target:** A production B2B SaaS platform — a public marketing site plus an authenticated customer/vendor portal behind it, backed by a Node.js/Express-style API.

**Engagement type:** Authorized, non-destructive grey-box web application VAPT (a real test account was provided; no denial-of-service, no bulk data extraction, no modification of real data, no exploitation beyond proof-of-concept).

**Tools:** Burp Suite (Proxy, Repeater, JWT Editor extension), curl.

---

## Summary

| Field | Value |
|---|---|
| Severity | **Critical** |
| CVSS v3.1 | 9.1 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| OWASP (2021) | A07 — Identification and Authentication Failures (also A02 — Cryptographic Failures) |
| CWE | CWE-347 (Improper Verification of Cryptographic Signature), CWE-287 (Improper Authentication) |
| Status | ✅ Fixed, independently reverified |

## Discovery process

While mapping the authenticated portal in Burp Suite, I noticed the session was a JSON Web Token (JWT), visible in both an `HttpOnly` cookie and — separately — in the browser's `localStorage` (a design issue covered under a related, still-open finding, not detailed here). Having a readable copy of the token made it straightforward to pull into Burp's JWT Editor and inspect.

### Step 1 — the initial anomaly

I took a genuinely-issued, captured token and edited its `exp` (expiry) claim to a timestamp *earlier than its own `iat` (issued-at) claim* — in effect, a token that claims to have expired before it was ever issued. I made no attempt to recompute the signature; the original signature bytes were left in place, now mismatched against the edited payload.

I sent this altered token to the dashboard's landing route.

**Result: `200 OK`, fully authenticated.**

That result alone was suspicious. A correctly implemented signature check should reject *any* payload tampering, regardless of what the `exp` claim itself says, because the signature no longer matches the (modified) bytes it is supposed to protect. If the server were actually verifying signatures, this request should have failed on that basis alone — independent of whatever the `exp` logic does.

### Step 2 — confirming the mechanism, not just the symptom

A narrow `exp`-handling bug and a complete signature-verification failure look identical from the outside on a single test, so I went further and tested the classic **`alg:none`** technique:

```
Header:    { "typ": "JWT", "alg": "none" }
Payload:   { "id": <arbitrary>, "role_id": <arbitrary, high-privilege>, ... }
Signature: <empty>
```

An `alg:none` JWT carries **no cryptographic signature at all** — by the JWT specification, the `none` algorithm literally means "trust this payload as-is, no verification required." A correctly configured verifier must explicitly allow-list which algorithms it is willing to trust and reject anything else outright; accepting whatever algorithm the token itself claims to use is a well-known, long-documented class of bug.

I set the token's claimed identity and role to values that did not belong to my test account at all — no signature, no prior access — and sent it to the same authenticated route.

**The server accepted it.** A normal, fully authenticated response, for an identity the token had simply *asserted*, with zero cryptographic verification behind it.

### Step 3 — proving real data access, not an SPA artifact

An important methodological point from this engagement: the application's dashboard *page* (the HTML shell) turned out to respond `200 OK` to essentially *any* request, regardless of authentication state at all. This is expected behavior for a single-page application — the real protected data is fetched via separate authenticated API calls made *after* the page loads, not embedded in the page response itself. Testing only the page URL would have overstated the finding; it would have proven nothing beyond "this page exists."

I located the actual data-returning endpoint the dashboard calls internally — the one returning real, account-specific business metrics — and repeated both techniques (`alg:none`, and the mismatched-signature method) directly against *that* endpoint.

**Both techniques succeeded against the real data endpoint too**, confirming this was a genuine authentication bypass capable of exposing real protected data, not an artifact of how single-page apps route requests.

### Step 4 — a second, independent confirmation

Using a separate, deliberately low-privilege test account's own genuinely-issued token, I swapped in a different account's identity and an elevated role claim — this time using the *original, now-mismatched* signature rather than the `alg:none` technique — and still received a fully authenticated response for the forged identity.

Two independent exploitation techniques, from two different accounts, both defeated the same check.

## Impact

Because the backend performed no cryptographic verification of the session token's signature, **any party — with no valid credentials, no stolen token, and no knowledge of the application's signing secret — could construct a JWT asserting any user ID and any privilege level**, and the server would treat it as a fully authenticated session for that identity.

This was a complete authentication bypass affecting every account on the platform, not limited to the tester's own test account, and it did not require first stealing a real token at all.

## Root cause

The authentication middleware was *decoding* the JWT — reading its claims — without ever invoking the JWT library's actual *signature-verifying* function. This is a common and genuinely serious class of bug: in most JWT libraries, "decode" and "verify" are superficially similar calls that behave very differently, and it's easy for a "just get the claims out" decode call to end up on an authentication-critical path by accident. Accepting `alg:none` compounded this: the application never pinned which signing algorithm it expected, letting the token's own header dictate how — or whether — it got checked at all.

## Remediation (confirmed applied)

- Explicitly pin the accepted signature algorithm in the verification call (e.g., HMAC-SHA256 only); never let a token's own header decide how it is verified.
- Always call the library's actual signature-verifying function on every protected route, not a bare decode, across the entire authenticated surface — not just the one route initially tested.
- Rotate the signing secret once the fix ships, and audit logs for any prior exploitation attempts that may predate the fix.
- Add server-side session revocation so a compromised or forged token can be invalidated independent of its natural expiry — a pure client-side/algorithm fix alone doesn't address a token already issued before the fix shipped.

## Verification

I retested the exact same two techniques — `alg:none` with an empty signature, and HS256 with a tampered payload against a mismatched original signature — directly against the real protected data endpoint, after the fix shipped.

Both attempts were rejected with a generic "invalid token" response, **indistinguishable from a request using a completely random, garbage token** — and clearly distinguished from the server's separate response to a request with no token at all. That distinction is the actual evidence of a correct fix: it shows the server is now validating the signature as a cryptographic check, rather than special-casing only the exact technique that was originally reported (which would have left the broader class of bug intact).

## Takeaways

- **Test the data layer, not just the page.** The initial proof-of-concept technically hit the wrong endpoint — a single-page application's shell HTML often loads regardless of authentication state, because the real access control lives in the API calls made after the page renders. Always trace through to where protected data actually gets returned before calling a bypass confirmed.
- **Confirm a technique at least two independent ways before calling it conclusive.** Reproducing this via two separate methods — and from two separate accounts — turned a plausible bug into a certainty, and ruled out the possibility that the first result was a fluke specific to one token or one account's state.
- **Verifying a fix means re-attempting the exact original exploit against the real resource, not checking a changelog or a lighter smoke test.** The retest here repeated the precise techniques that worked originally, against the endpoint that actually matters.

## Related public vulnerability classes (for context, not direct matches)

This is a bespoke finding in a custom application, so it carries no CVE of its own — CVEs are assigned to named, versioned, publicly-distributed software, not one-off internal applications. For context on how common and serious this root cause is industry-wide:

- **CVE-2015-9235** — `jsonwebtoken` npm package (pre-4.2.2): a classic `alg:none`/algorithm-confusion vulnerability in a widely used JWT library.
- **CVE-2016-10555** — `jwt-simple`: the same class of algorithm-confusion bug in another popular JWT implementation.

---

## Disclaimer

This write-up describes an authorized, non-destructive penetration test performed with the system owner's permission. All identifying details — organization name, domains, IP addresses, internal file paths, and personal data of individuals other than the author — have been removed or generalized. No real user data was accessed, modified, or exfiltrated at any point; all proof-of-concept steps stopped at confirming access, consistent with a non-destructive testing methodology. This finding was reported to the affected organization and independently reverified as fixed.

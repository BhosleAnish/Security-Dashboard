# Case Study: Logout Did Not Reliably Terminate the Session (Medium-High)

**Anish Bhosle | Authorized web application penetration test (grey-box) | OWASP WSTG / OWASP Top 10 (2021) / CVSS v3.1**

---

**Status:** Reported to the affected organization and **confirmed fixed** through a dedicated retest, repeating the exact original reproduction steps against the live fix across multiple attempts. All identifying details — organization name, domains, IP addresses, internal paths, and personal data — have been removed or generalized throughout.

**Target:** A production B2B SaaS platform — a public marketing site plus an authenticated customer/vendor portal (a single-page application) behind it.

**Engagement type:** Authorized, non-destructive grey-box web application VAPT (a real test account was provided; no denial-of-service, no bulk data extraction, no modification of real data, no exploitation beyond proof-of-concept).

**Tools:** Browser DevTools (Application/Storage inspection), manual reproduction.

---

## Summary

| Field | Value |
|---|---|
| Severity | **Medium-High** |
| Likelihood | Medium — requires browser/device access after the legitimate user believes they've logged out; confirmed intermittent, not guaranteed on every attempt |
| Impact | High when it occurs — full authenticated access with zero credentials |
| OWASP (2021) | A07 — Identification and Authentication Failures |
| CWE | CWE-613 (Insufficient Session Expiration), CWE-287 (Improper Authentication) |
| Status | ✅ Fixed, independently reverified |

## Discovery process

After logging out through the application's own UI, I navigated directly back to the authenticated dashboard route by typing the URL fresh into the address bar — not clicking an in-app link, a genuinely new navigation, the kind of thing a real user might do out of habit seconds after logging out.

**On more than one occasion, this returned me straight into the fully authenticated dashboard.** No login prompt. No credentials re-entered. No indication anything was wrong from the user's side.

### Tracing the mechanism

Inspecting browser storage (`localStorage` and cookies) around the moment this occurred showed the likely cause. The application wrote a "logout event" marker to `localStorage` on logout — a pattern that's reasonable on its own, almost certainly intended to synchronize logout across multiple open browser tabs: tab A logs out, writes a timestamp, and a listener in tab B is supposed to notice that timestamp and log itself out too.

The problem: I captured a state where this marker **was** present, with a valid, recent timestamp — **while the dashboard was still fully loaded and authenticated**, with a valid session token still sitting in both `localStorage` and cookies. This showed the stale-session check was only being enforced through a *live, in-memory event listener* running in tabs that happened to already be open at the moment of logout. It was never *re-checked on a fresh page load* — so navigating to the dashboard freshly, or reloading it, could inherit a session token that should have already been dead.

### Being honest about reproducibility

This is the part I want to be specific about, because it would have been easy to misrepresent in either direction: **this was not reproducible on every single attempt.**

A controlled retest — log out, then immediately type the dashboard URL fresh in the same tab — failed to reproduce the issue once. On a later attempt, under what looked like identical conditions, it succeeded (i.e., the stale session was still live). This points to a **timing or race condition** in how the logout flow cleared session state — something asynchronous or incomplete happening at logout time — rather than a deterministic, every-time bypass.

An intermittent failure to actually log a user out is still a real, reportable security gap. Describing it as "sometimes reproducible" rather than either "always happens" (overstating it) or quietly dropping it for being hard to pin down (understating it) is what makes the finding — and the later verification that it's actually fixed — trustworthy.

## Steps to reproduce

1. Log in; confirm a valid session token is present in both `localStorage` and cookies.
2. Click **Logout** through the application's own UI.
3. Navigate directly to the authenticated dashboard route — a fresh URL entry or reload, not a link click.
4. On at least one of several repeated attempts: the dashboard loads fully authenticated, with the session token still present in storage, despite a "logout event" timestamp already having been recorded.

## Impact

A user — or anyone with physical/browser access after them, such as on a shared computer, an unlocked device, or a brief window of unattended access — could, on some occasions, regain full authenticated access after the legitimate user believed they had logged out. No password, no token theft, and no further interaction required beyond navigating to the right URL.

## Remediation (confirmed applied)

- Check for a newer "logout event" timestamp on **every** page load — not only via the live cross-tab `storage` event listener, which only fires in tabs that were already open at the moment of logout — and redirect to login before rendering any authenticated content if one is found.
- Make the logout flow's clearing of session storage and cookies fully synchronous before completing the redirect, rather than allowing any window where stale state can still be read.
- Add server-side session revocation. This ties directly to a related, more severe finding from the same engagement (a JWT signature-verification bypass, written up separately): purely client-side logout can never invalidate a copy of the token that's been saved somewhere else — browser history, a proxy log, DevTools — which remains valid server-side regardless of what the client does, until the token's natural expiry.

## Verification

Retested before and after the fix shipped:

- **Before logout:** session cookie present (`HttpOnly: true`, `Secure: true`) and a valid token/user object present in `localStorage`, as expected.
- **After logout:** the session cookie was genuinely removed, and the token/user object was genuinely cleared from `localStorage`.
- **Navigating directly to the dashboard afterward** (fresh URL entry, not a link click) now consistently redirected to the login page, across repeated attempts.

Because the original issue was intermittent rather than deterministic, repeated attempts mattered here specifically — a single clean retest wouldn't have been strong evidence of a real fix, given that the original bug itself didn't reproduce on every attempt either. Continued monitoring for regression is a reasonable recommendation precisely because of that original intermittency.

## Takeaways

- **An intermittent bug is still a real bug — report it as what it is.** Neither overstating a flaky reproduction as deterministic, nor dismissing it as "couldn't reliably reproduce, no finding," serves the client or the report's credibility.
- **Trace the actual mechanism, not just the symptom.** Understanding *why* it was intermittent (a live-listener check with no fresh-load re-check, plus a likely async clearing step) is what made the recommended fix specific and testable, rather than a vague "investigate further."
- **When the original bug was flaky, verify with repetition, not a single clean pass.** One successful retest after a fix for an intermittent bug proves less than it would for a deterministic one.

---

## Disclaimer

This write-up describes an authorized, non-destructive penetration test performed with the system owner's permission. All identifying details — organization name, domains, IP addresses, internal file paths, and personal data of individuals other than the author — have been removed or generalized. No real user data was accessed, modified, or exfiltrated at any point; all proof-of-concept steps stopped at confirming access, consistent with a non-destructive testing methodology. This finding was reported to the affected organization and independently reverified as fixed.

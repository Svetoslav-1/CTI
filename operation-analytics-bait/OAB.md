# Operation Analytics Bait: Fake Google Recruiter → Live-Panel Google Credential Phish

> **Status:** Draft teardown, full chain, WebSocket command set and backend hosting mapped; takedown reports **pending** · **Lure received:** 2026-12-06 · **Infra deployed:** 2026-12-02 · **Analyst:** Svetoslav (`Svetoslav-1`)
> **Classification:** Credential phishing + real-time MFA relay (Google / Microsoft / Okta), recruiter / job-interview lure, manually operated live panel
> **Disclosure:** IOCs defanged. Recipient address redacted. Analyst test data is fake; the test password is redacted in all screenshots. Report to Vercel, Namecheap (registrar + hosting), Postmark and JazzHR **before** public release.

---

## 1. Summary

A **recruiter-lure phishing chain** impersonating a "Google Cloud Technical Talent Acquisition" recruiter.
The email is sent through a **legitimate JazzHR (applicant tracking system) prospect-outreach account**
and relayed by **Postmark**, so it passes SPF/DKIM for `jazz.co`. The visible link reads `cloud.google.com/…`, but the
real link is a Postmark click-tracker that redirects to a **client-side math-captcha gate on Vercel**. The gate then forwards to a
**React SPA on a second Vercel project** that:

1. presents a **"Google Analytics, book a call with our HR team"** scheduler (name, business email, phone, slot),
2. then a pixel-faithful **fake Google sign-in** (`/login` → `/password`),
3. streams every step **live over WebSocket** to an operator backend at **`magnitude68[.]online/ws`**.

The backend sends a **visitor notification** on every page load and keeps **one persistent victim record** across page
transitions (`client_id` reconnect). After the password step the page **waits for an operator command**, so this is a
**manually driven real-time MFA-relay panel**. The bundle contains **12 routes** covering Google, **Microsoft and Okta** 2FA,
authenticator / SMS / email OTP and number-matching ("click-code") screens. The operator can push any screen, show fake
errors, and **mirror the real challenge** (`prefill_code` with code + phone/email hints) while logging in to the real IdP with
the stolen password. No operator responded during analysis.

Low-effort, single-operator build: an unedited template captcha script, a Google Cloud email leading to a Google Analytics page,
an exposed nginx version, and **no SPA fallback on Vercel**, so a reload on `/password` returns Vercel's 404 to the victim.

---

## 2. Delivery

| Element | Detail |
|---|---|
| Sender infra | `mail.jazz[.]co` (JazzHR, legitimate). `jazz.co` SPF includes `spf.mtasv.net` (Postmark), SendGrid, Marketo, Salesforce, Google |
| Persona | "Leah Bankett", Technical Talent Acquisition, Google Cloud |
| Pretext | Unsolicited recruiter outreach: cloud / DevOps / AI roles, "no pressure, just connect" |
| Tells | Generic "Hi there", no role or location, keyword-stuffed tech list ("…Claude API, OpenAI API…"), double period in greeting |
| Displayed link | `hxxps://cloud.google[.]com/careers-meeting-with-leah-bankett` (path does not exist) |
| Real link | `hxxps://track.pstmrk[.]it/3s/captcha-humanverification.vercel.app%2F/qgJBAQ/TN-JAQ/AQ/7d9137c4-dbce-4558-ae6b-8854cb2a1eaf/1/rHnoDKg3XY` |
| ATS footer | `hxxp://app.jazz[.]co/app/resumes/external/prospect_20250528234705_EHBGIVC7FDYPQ0X2/request_20261206115327_WKVAR4JYADVZ4KG6/6b154cb846693` |

**Reading the JazzHR IDs:**
- `prospect_20250528234705…`: the recipient was added as a prospect on **2025-05-28 23:47:05**. The list was built ~18 months before the send (likely scraped / imported).
- `request_20261206115327…`: this outreach was sent **2026-12-06 11:53:27** (UTC, presumed).

The Postmark tracking ID is **unique per recipient**. A click confirms to the operator that the address is live and engaged.

---

## 3. Redirect chain

```
mail (JazzHR via Postmark)
  └─ track.pstmrk[.]it/3s/…/7d9137c4-…        302 → https://captcha-humanverification.vercel[.]app/
       (Server: awselb/2.0, X-Robots-Tag: noindex)
  └─ captcha-humanverification.vercel[.]app   "Security Check", a+b math captcha (client-side)
       └─ window.location.href = REDIRECT_URL
  └─ application-form-ou6e.vercel[.]app/        Google Analytics "book a call" scheduler
       └─ /login?email=<victim>                 fake Google "Sign in"
       └─ /password?email=<victim>              fake Google "Welcome / Enter your password"
            └─ wss://magnitude68[.]online/ws    live operator panel (all steps)
```

---

## 4. Stage analysis

### 4.1 Gate: `captcha-humanverification.vercel[.]app`
- Files (body sizes): `/` (1300 B), `/styles.css` (2444 B), `/app.js` (2065 B); `/favicon.ico` → 404.
- `app.js` is **unobfuscated and template-commented** (*"Change this to any relative page in your project or a full URL"*,
  *"match the screenshot style"*), which suggests AI-generated or copy-pasted.
- Random `a+b` (1–9), validated **in the browser only**; a wrong answer only regenerates the challenge (no network traffic).
- Hardcoded `const REDIRECT_URL = "https://application-form-ou6e.vercel.app/";`
- Purpose: **anti-scanner**. Crawlers and sandboxes that don't solve it see only "Security Check".
- `Last-Modified: Wed, 02 Dec 2026 14:27:38 GMT`; `Age: 365388` at fetch time, which works back to the same moment. The `fra1` edge copy has been cached since deploy.

### 4.2 Payload: `application-form-ou6e.vercel[.]app`
- **Vite + React SPA**: `<div id="root">`, `<title>Google Security Notification</title>`.
- `/` HTML 454 B, `Last-Modified: Wed, 02 Dec 2026 14:24:38 GMT`. Deployed **3 minutes before** the gate.
- Bundle: `/assets/index-DOrhGb0k.js` (~1.04 MB), `/assets/index-5r6Zqqzn.css` (~321 KB), `/css/Landing.css`,
  `/assets/ic_analytics.svg`, `/assets/ic_analytics_text.png`, `/favicon.png`; Roboto from `fonts.gstatic[.]com`.
  The bundle is large for three screens, so it likely contains **additional operator-pushable screens** (2FA, etc.).
- `-ou6e` suffix: Vercel's random suffix when a project name is already taken.
- **Brand mismatch:** email = Google Cloud; page = Google Analytics; tab = "Google Security Notification". Reused kit.
- Screens:
  1. **Scheduler** (`/`): "Your meeting with HR Team", 15–20 min, Google Meet; fields First/Last name, **Business email**, phone, date, time, 2 consent checkboxes, "Confirm & Schedule".
  2. **Sign in** (`/login?email=`): email pre-filled from step 1.
  3. **Password** (`/password?email=`): Google "Welcome" account chip, "Try another way".
- Client-side **IP geolocation** via **`hxxps://ipapi[.]co/json/`** before every submit (ip / country / city / region added to every message).
- Stack: React + **React Router** + **MUI** (+ an Ant Design-style form library); `flagcdn[.]com` flags for the phone country-code picker; footer link `support.google.com/chrome/answer/6130773` (Guest-mode help, copied from the real page).
- No business-email validation observed (fake `.co` domain accepted).
- **Operator bug:** no Vercel SPA rewrite. A full reload of `/password` returns **Vercel `404: NOT_FOUND`** (deployment intact; not `DEPLOYMENT_NOT_FOUND`).

### 4.3 Backend: `magnitude68[.]online`
- `GET /ws` → `101 Switching Protocols`, `Server: nginx/1.24.0 (Ubuntu)`. Stock Ubuntu 24.04 package, `server_tokens` on, **no CDN in front**.
- Self-managed VPS. A new WebSocket opens per page / route.

| Field | Value |
|---|---|
| A | `66.29.149[.]208` |
| IP owner | **Namecheap, Inc.**, NetName `NAMEC-4` (US), i.e. Namecheap hosting / VPS |
| Hosting abuse | `abuse@namecheaphosting.com` · +1-323-375-2822 |
| Registrar | **NameCheap, Inc.** (IANA 1068), abuse `abuse@namecheap.com` · +1.9854014545 |
| NS | `dns1.registrar-servers.com`, `dns2.registrar-servers.com` (Namecheap BasicDNS) |
| Created | **2026-05-26 08:34:58 UTC** |
| Updated | 2026-05-31 08:36 UTC |
| Expires | 2027-05-26 (1-year registration) |

- **Aged domain:** registered **~6 months** before the Dec 2 front-end deployment, a common way to beat newly-registered-domain filters.
- **Single-vendor stack:** domain, DNS and server are all Namecheap, so **one abuse report chain removes the whole backend**.
- Non-descript name (`magnitude` + 2 digits) suggests possible sibling `magnitude<NN>.online` domains (to check).

---

## 5. WebSocket protocol (`wss://magnitude68[.]online/ws`)

JSON messages, all keyed on `"type"`.

| Dir | Size | Message | Meaning |
|---|---|---|---|
| ← | 71 | `{"type":"connected","client_id":"<new uuid>"}` | server assigns an ID on every new socket |
| → | 71 | `{"type":"reconnect","client_id":"<stored uuid>"}` | page re-asserts its **persisted** victim ID (browser storage) |
| ← | 102 | `{"type":"reconnected","client_id":"<stored uuid>","message":"Session restored"}` | socket bound to the existing victim record |
| → | 227 | `{"type":"send_notification", ip, country, city, region, user_agent}` | **visitor alert** on page load (likely pushed to operator, e.g. Telegram) |
| → / ← | 15 | `{"type":"ping"}` / `{"type":"pong"}` | ~30 s heartbeat, keeps the victim "online" in the panel |
| → | 313 | `form_submit` / `submit_type:"landing"` | firstName, lastName, email, phone, date, time + client_info |
| → | — | `form_submit` / `submit_type:"sign-in"` | email + client_info |
| → | 378 | `form_submit` / `submit_type:"password"` | email, **password** + client_info |

Example (analyst fake data):
```json
{"type":"form_submit","submit_type":"landing",
 "data":{"firstName":"John","lastName":"Kerstov","email":"j.kerstov@northwind-logistics.co",
         "phone":"+359 88 000 0000","date":"22/12/2026","time":"19:00"},
 "client_info":{"ip":"<analyst VPN exit>","country":"Bulgaria","city":"Sofia","region":"Sofia-Capital",
                "user_agent":"Mozilla/5.0 (X11; Linux x86_64) … Chrome/146.0.0.0 Safari/537.36"}}
```

**Behaviour after the password:** the only server reply was `pong`. The page sat in a loading state waiting for a
**server→client command**: a **manual operator** pushes the next screen. Data is sent **per step**, so an abandoned flow
still leaks name, work email and phone.

### 5.1 Server → client command set (from the `onmessage` handler in `index-DOrhGb0k.js`)

| Command | Fields | Effect on the victim page |
|---|---|---|
| `connected` | `client_id` | If an ID is already stored: **ignore** and wait for `reconnected`. Else store it, send geo / `send_notification`, then initial data |
| `reconnected` | `client_id` | Restore the stored victim ID, resend initial data |
| `navigate` | `route` | Go to a kit screen (SPA route); an **absolute `http(s)://` URL → full redirect** (e.g. real Google after the theft) |
| `navigate_with_error` | `route`, `error_type`, `message` | Go to a screen **with an error banner** ("Wrong password", "Code expired") to force a re-entry |
| `show_error` | `error_type`, `message` | Error on the current screen without navigating |
| `submit_ack` | `submit_type` | Acknowledge a submitted step |
| **`prefill_code`** | `verification_type`, `code`, `route`, `phone_hint`, `email_hint` | Navigate to a verification screen and **display operator-supplied values**: the number-matching digit and masked phone/email hints copied from the **real** IdP challenge |
| `pong` | — | heartbeat reply |
| *(other)* | — | `console.log('[WS] Unknown message type:')` |

On disconnect the page **reconnects after 3 s**; heartbeat `ping` every **30 s**.
Client → server types: `ping`, `reconnect`, `send_notification`, `form_submit`.
Victim ID persisted in **`sessionStorage['ws_client_id']`**; email kept in `user_email`. Geolocation is cached per page context, and `send_notification` is sent once per context.

`form_submit` `submit_type` values in the bundle: `landing`, `sign-in`, `password`, `authenticator-code`, `click-code`,
`phone-otp`, `email-otp`, `microsoft`, `okta`. Error / verification types handled: `password`, `phone`, `sms`, `email`,
`auth`, `authenticator`, `click`, `microsoft`, `okta`.

### 5.2 Kit screens (React Router routes)

| Route | Component | Purpose / visible text (from bundle) |
|---|---|---|
| `/` | `FA` | Google Analytics "book a call" scheduler (PII + business email) |
| `/login` | `qA` | Google "Sign in" (email) |
| `/password` | `JA` | Google "Welcome" (password) |
| `/authenticator-code` | `lK` | "Verify your identity · Get a Verification Code from Authenticator App · Enter code" |
| `/click-code` | `cK` | **Number matching:** *"Check your phone. Google sent a notification to your phone. Tap **Yes** on the notification, then tap **⟨n⟩** on your phone"*. ⟨n⟩ = operator-pushed `prefill_code.code` (placeholder `??`) |
| `/phone-number` | `aK` | "Account recovery · confirm the phone number you added to your account •••• ••••" |
| `/phone-otp` | `oK` | SMS code entry (`phone_hint` shown) |
| `/email-otp` | `sK` | Email code entry (`email_hint` shown) |
| `/microsoft-2fa` | `GA` | **Microsoft:** "Enter the code displayed in the Microsoft Authenticator app on your mobile device" / "This code does not work…" |
| `/okta-2fa` | `VA` | **Okta:** "Sign in with your account to access the Okta Dashboard" / "Wrong code. Please try again." |
| `/done` | `FA` | Renders the **landing scheduler again** (no real completion page) |
| `/*` | `FA` | Catch-all → landing |

Google screens reuse **real Google CSS class names** (`VfPpkd-*`, `x9zgF`, `dMNVAe`, `Sevzkc`…) lifted from accounts.google.com markup, plus a `/loader.gif` spinner.

**Assessment:** the Microsoft and Okta routes show the kit is built for **corporate SSO accounts** behind a Google-branded lure, which matches the "Business email" field.
The `/click-code` screen **confirms live relay**: the number it asks the victim to tap can only come from a real Google sign-in the operator is performing at that moment.
Typical flow: victim submits the password → the operator enters it at the real IdP → the IdP issues a challenge → the operator pushes
`prefill_code` (number / hints) or `navigate` to the matching OTP screen → the victim approves or types the code → the operator completes the login →
`navigate` to an absolute URL (real site) or `/done`. Passkeys / FIDO2 defeat this; push, number matching, TOTP and SMS do not.

### 5.3 Operator OPSEC failures
- **Verbose debug logging left in production:** every command is printed to the victim's console (`[WS] Received:`, `[WS] Navigate to:`, `[WS] Prefill code for:`). Sandboxes that record console output capture the operator's actions in clear text.
- No obfuscation; readable command names.
- No Vercel SPA rewrite (404 on reload).

---

## 6. Timeline (UTC)

| When | Event |
|---|---|
| 2025-05-28 23:47 | Recipient added as a JazzHR prospect |
| 2026-05-26 08:34 | `magnitude68.online` registered at Namecheap |
| 2026-05-31 08:36 | Domain record updated (likely DNS / NS setup) |
| 2026-12-02 14:24:38 | `application-form-ou6e` deployed |
| 2026-12-02 14:27:38 | `captcha-humanverification` deployed |
| 2026-12-06 11:53:27 | Lure sent (JazzHR request ID) |
| 2026-12-06 ~15:23 | Email reviewed on mobile (Sofia 17:23) |
| 2026-12-06 19:57–20:18 | Full chain walked in an isolated VM via Burp, behind a VPN, with fake data |

---

## 7. MITRE ATT&CK

| Tactic | Technique |
|---|---|
| Reconnaissance | T1589.002 Gather Victim Identity Information: Email Addresses (prospect list, 2025) |
| Resource Development | T1583.001 Acquire Infrastructure: Domains (`magnitude68.online`) |
| Resource Development | T1583.003 Acquire Infrastructure: VPS |
| Resource Development | T1583.006 Acquire Infrastructure: Web Services (Vercel) |
| Resource Development | T1585.002 Establish Accounts: Email Accounts (JazzHR account abused for sending) |
| Initial Access | T1566.002 Phishing: Spearphishing Link |
| Reconnaissance | T1598.003 Phishing for Information: Spearphishing Link (PII in scheduler) |
| Credential Access | T1056.003 Input Capture: Web Portal Capture |
| Credential Access | T1111 Multi-Factor Authentication Interception (OTP / number-matching relay via `prefill_code`) |
| Collection / Discovery | Victim geolocation via `ipapi.co` before exfil |
| Defense Evasion | T1036 Masquerading (Google Cloud / Analytics / Sign-in) |
| Defense Evasion | Link text ≠ href; trusted-sender relay (JazzHR + Postmark); client-side captcha gate to block scanners |
| Command and Control | T1071.001 Application Layer Protocol: Web Protocols (WebSocket exfil) |

---

## 8. IOCs

**Network**
- `magnitude68[.]online` (backend, `/ws`) → `66.29.149[.]208` (Namecheap, `NAMEC-4`)
- `captcha-humanverification.vercel[.]app` (gate)
- `application-form-ou6e.vercel[.]app` (payload)
- Redirector: `track.pstmrk[.]it/3s/…/7d9137c4-dbce-4558-ae6b-8854cb2a1eaf/…` (legit Postmark, abused)
- Sender: `mail.jazz[.]co` (legit JazzHR, abused)

**Email**
- Display persona: `Leah Bankett`, "Technical Talent Acquisition / Google Cloud"
- Footer: "Technical Talent Acquisition · Cloud Infrastructure · AI · DevOps Engineering"
- Body marker: `careers-meeting-with-leah-bankett`
- JazzHR prospect `EHBGIVC7FDYPQ0X2`, request `WKVAR4JYADVZ4KG6`

**HTTP / content**
- Gate `app.js` ETag `W/"9d97f0d5609aa30ad879d355453bae72"`, marker `const REDIRECT_URL =`
- Payload `/` ETag `"bcd2017df972d72df7f541ac82625db8"`, `<title>Google Security Notification</title>`
- Bundle `/assets/index-DOrhGb0k.js`, `/assets/index-5r6Zqqzn.css`, `/css/Landing.css`, `/assets/ic_analytics.svg`, `/assets/ic_analytics_text.png`
- SPA routes `/login?email=`, `/password?email=`

**Content fingerprints** (SHA-256, fetched 2026-12-06 20:23 UTC; re-verified against the evidence archive with `sha256sum -c`, all OK)

| Artifact | Size | SHA-256 |
|---|---|---|
| Gate `/` (`index.html`) | 1300 B | `64b4925233e65eda96e4f4c4784bdd681fc2006c5f5206eea84a1c0e453e9ec8` |
| Gate `/app.js` | 2065 B | `383f2d624e7a98ada5e3246c2d2798c8991b3ef066bb739d51b32632332b8a52` |
| Gate `/styles.css` | 2444 B | `673c5446932aa8d3e48aaead651db36fd211bade44b1d9328b959d7a8087fdb2` |
| Payload `/` (`index.html`) | 454 B | `2f42a721d9441ee3962ce09e18c3271d8f0fbee3052dee53553c459e60b1c719` |
| Payload `/assets/index-DOrhGb0k.js` | 1,042,698 B | `2fc32299b5e78801e309b0277eceb76b2c8a46c666901e68cbd38d54b6196345` |
| Payload `/assets/index-5r6Zqqzn.css` | 321,122 B | `1febcd96d8e0cf8580ce46c5ed6fa68ee935c72947e7896ea00c50a06e467ab9` |
| Payload `/css/Landing.css` | 6613 B | `db3654ae64f087272b1b925f1a5bd5c2b32f0e0e6e4af983ac85fae127772fb8` |
| Payload `/assets/ic_analytics.svg` | 658 B | `aa7d39ae684b9dc29b319257ad078f97fd90350aa6ace71fc9cfb66eb316c045` |
| Payload `/assets/ic_analytics_text.png` | 15,242 B | `5cdef5805fe4cbd5c5262be36061960442f40ed2fab3a098904a3c20ec4c92b6` |
| Payload `/favicon.png` | 837 B | `e2f16519ced764c07ab405dfe32daf67d274b1a5673823b19e190710ad3e7b52` |

> Pivot on the **JS bundle and gate `app.js`** hashes (kit code). The favicon / analytics icons are probably copied Google assets, so they are weak as unique IOCs.

**WebSocket strings**
`"type":"form_submit"`, `"submit_type":"landing"|"sign-in"|"password"`, `"type":"send_notification"`,
`"type":"reconnect"`, `"message":"Session restored"`, server commands `navigate`, `navigate_with_error`, `show_error`,
`submit_ack`, `prefill_code` (`verification_type`, `phone_hint`, `email_hint`).

**Bundle strings (kit fingerprint)**
`wss://magnitude68.online/ws`, `[WS] Ignoring new id – waiting for reconnect`, `[WS] Prefill code for:`,
`[WS] Navigate with error to:`, `useWebSocket must be used within a WebSocketProv…`, routes `/click-code`, `/microsoft-2fa`, `/okta-2fa`.

**Third-party calls from the victim browser:** `hxxps://ipapi[.]co/json/` (geolocation), `flagcdn[.]com` (flags).

---

## 9. Hunting & detection

**Mail gateway**
- Inbound from `jazz.co` where the body contains `google.com` + `careers-meeting` or link text ≠ href domain.
- Any `track.pstmrk.it` URL whose encoded target is `*.vercel.app`.

**Proxy / DNS**
- DNS / SNI for `magnitude68.online`; WebSocket `Upgrade` to it with `Origin: *.vercel.app`.
- Visits to `*.vercel.app` with title "Google Security Notification" or "Security Check".
- Sequence: `*.vercel.app` → `ipapi.co/json/` → WebSocket upgrade to a non-Google host, all within seconds.

**Identity provider (post-compromise)**
- Google / Entra / Okta sign-ins whose password step comes from a VPS ASN, followed by an MFA approval from the user's usual device a few seconds later (relay pattern).
- Prefer phishing-resistant MFA (passkeys / FIDO2) for at-risk staff; it breaks this kit's relay.

**External pivots**
- urlscan: `page.title:"Google Security Notification"`, `domain:*.vercel.app AND page.title:"Security Check"`,
  `filename:"index-DOrhGb0k.js"`, other `application-form-*` and `captcha-*` Vercel projects.
- Passive DNS + WHOIS on `magnitude68.online` (registrar, creation date, A record → hosting ASN).
- CT logs: `%.magnitude68.online`. Look for sibling `magnitude*.online` naming.
- Reverse IP / passive DNS on `66.29.149.208` (other domains on the same VPS); Shodan `ip:66.29.149.208` for open ports and other vhosts.
- Overlap with **Operation Ivory Mailbox** is weak: Namecheap domains and stock `nginx/1.24.0 (Ubuntu)` are both very common. Different hosting, kit and lure. Not an attribution link.
- Search for other JazzHR/Postmark-relayed "Google Careers" lures (same persona / footer text).

---

## 10. Open items

- [x] Server→client command vocabulary (§5.1) and kit routes (§5.2)
- [x] Geolocation API host: `ipapi.co/json/`
- [x] Static analysis of all kit screens (§5.2)
- [ ] Optional: screenshot the hidden screens live (in-app navigation only; a reload gives 404)
- [x] WHOIS / hosting for `magnitude68.online` (§4.3)
- [ ] Passive DNS + reverse IP on `66.29.149.208`; crt.sh for `magnitude68.online`; sibling `magnitude*.online`
- [x] SHA-256 of all gate + payload files (§8)
- [ ] Ask ФМИ colleagues whether others received the "Leah Bankett" lure
- [ ] Clear site storage for `application-form-ou6e.vercel.app` in the analysis browser (drops victim ID `af09856b-…`)

## 11. Responsible disclosure checklist

- [ ] Vercel abuse (`vercel.com/abuse`): both projects
- [ ] **Namecheap Hosting**, `abuse@namecheaphosting.com`: VPS `66.29.149.208` (kills the backend for all front-ends)
- [ ] **Namecheap Registrar**, `abuse@namecheap.com`: suspend `magnitude68.online`
- [ ] Postmark, `abuse@postmarkapp.com` (tracking ID `7d9137c4-…`)
- [ ] JazzHR: abusive prospect-outreach account (prospect / request IDs)
- [ ] Google Safe Browsing + Microsoft SmartScreen
- [ ] CERT Bulgaria / GovCERT.bg (FYI)
- [ ] Publish only after takedown

---

## Analyst notes
- Analysis was done in an isolated VM through Burp Suite, behind a VPN, with fabricated identity data only.
- The analyst's address did click the Postmark link (21:57 local), so expect follow-up lures.
- The test password contains offensive wording and is **redacted** in all screenshots and text (`analytics-bait-password-submit-redacted.png`).

## Files
- `operation-analytics-bait.md`: this teardown
- Screenshot (redacted): `analytics-bait-password-submit-redacted.png`
- Raw captures (local): `~/cases/analytics-bait/raw/` (bodies + `.headers` for every gate / payload file, `SHA256SUMS`)

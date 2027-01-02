# GTR — Global Threat Radar MVP 1.0

## Run on Mac
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
streamlit run app.py
```
Open the local URL printed by Streamlit, usually http://localhost:8501.

## Optional API keys
Put your own keys in `.env` locally:
```
ABUSEIPDB_API_KEY=your_key
VIRUSTOTAL_API_KEY=your_key
RANSOMWARE_LIVE_API_KEY=your_ransomware_live_pro_api_key
```
Never commit `.env` or expose keys in frontend code.

### Dark Web Watch (optional live feed)

GTR can display ransomware leak-site victim claims returned by the authenticated
Ransomware.live Pro API. Create an API key through
[ Ransomware.live API documentation ](https://api-pro.ransomware.live/docs),
then set `RANSOMWARE_LIVE_API_KEY` in the server environment or Streamlit Secrets.
The key is sent only from the server to `https://api-pro.ransomware.live`.

This feed covers ransomware-group leak-site claims; it is not a complete search
of dark-web marketplaces, carding shops, private forums or every scam operation.
A listing is an unverified claim until independently corroborated. GTR never opens
Tor/onion links or downloads alleged stolen data. The on-screen watch-term alerts
refresh while the Dark Web Watch page is open; they are not background email or
push notifications.

### Personal Data Leak Check (LeakCheck + optional HIBP + Razorpay)

GTR provides one free personal data-leak report per verified Google account
email. The complimentary check uses the LeakCheck Public API, which requires no
API key and returns breach-source names, dates and exposed-data categories. It
does not return passwords or the underlying leaked values. LeakCheck permits
commercial use of its Public API when GTR displays a visible
[Powered by LeakCheck](https://leakcheck.io/) link. The Public API is limited
to one request per second; GTR serialises lookups within each app process.

After the free report, users can purchase additional report credits:

- One additional report: INR 59
- Three additional reports: INR 149

The check uses only the signed-in, Google-verified email address. The optional
name is used only to personalise the recovery plan and is not sent to either
provider. Before each search, the user must explicitly consent to sending the
email address to the selected provider. Paid reports use HIBP when a valid
`HIBP_API_KEY` is configured; otherwise, GTR continues to use LeakCheck Public
API. HIBP data is attributed in the report. The report is held in the browser
session only; GTR does not display, retrieve or store plaintext passwords or
stolen record values.

The **My Dark Web / Deep Web Exposure** view in More Tools reuses this same
report entitlement and credit balance; it does not create a second free report.
It is a self-exposure check of the signed-in user's Google-verified email against
indexed breach-intelligence sources, not a live crawl of all dark-web or
deep-web services. The optional name is only for personalising the recovery
guidance and is not searched. Phone-number searches and lookups of other
people's identifiers are not enabled. A future alternative-identifier check
would require an independent ownership-verification flow and a provider/API
that supports the identifier without returning plaintext stolen records.

To enable report entitlements and payments:

1. Run `database/personal_exposure_payments.sql` in Supabase SQL Editor. This
   creates the one-free-report entitlement, atomic report reservation/credit
   functions and a server-only Razorpay Payment Link ledger.
2. Confirm the existing `[razorpay]` API key ID/secret and `[rate_limit]`
   Supabase URL/service key are configured in Render.
3. Optional: obtain an HIBP API subscription tier that supports individual
   email searches and add `HIBP_API_KEY` to Render's private `secrets.toml`
   or server environment. This is not required for the free LeakCheck report.
4. Redeploy and test with Razorpay test mode before switching to live payments.

The payment page uses server-created Razorpay Payment Links. GTR confirms a
payment by fetching the link from Razorpay and matching its owner, reference,
pack, amount and paid status before the Supabase function adds credits. A
provider failure releases the reserved free report or paid credit. Do not
manually grant credits based on a browser redirect or screenshot.

For HIBP-powered paid reports, HIBP's API terms prohibit a simple re-skin of its
breach search. GTR presents breach context together with a personalised recovery
plan and clear HIBP attribution. Review HIBP's current API terms and product
requirements before enabling the commercial HIBP route. Direct email search
sends the email address to HIBP. The HIBP k-anonymity email search requires a
higher plan and is not used by this direct-search feature.

Razorpay and HIBP keys must remain server-side. Never place them in browser
code, public repository files or user-visible logs. SpyCloud and additional
dark-web/stealer-log feeds are not included in this first release; they require
separate commercial approval.

References:
- LeakCheck Public API: https://docs.leakcheck.io/public-api/lookup
- HIBP API: https://haveibeenpwned.com/API/V3
- HIBP Product FAQ: https://haveibeenpwned.com/ProductFAQ
- HIBP Terms: https://haveibeenpwned.com/TermsOfUse/

## Deploy to Streamlit Community Cloud
1. Create a GitHub repository.
2. Upload the contents of this folder to its root.
3. Go to https://share.streamlit.io/ and connect GitHub.
4. Select your repository, branch and `app.py`.
5. Add optional keys in app Secrets:
```
ABUSEIPDB_API_KEY = "your_key"
VIRUSTOTAL_API_KEY = "your_key"
```
6. Deploy; the host creates your public URL.


## Deploy GTR on Render (custom-domain website)

This repository includes a Render Blueprint and Docker startup script so the existing
Streamlit application can be tested on Render before connecting a custom domain.
The initial Blueprint uses the **Free** web-service plan to avoid creating a paid
service without the owner's approval. Free services sleep after 15 minutes without
traffic and can take about a minute to wake; Render says Free instances are for
testing and prototypes, not production. Upgrade the service to paid compute before
a wider public launch.

### 1. Create the Render service

1. Sign in at https://dashboard.render.com/.
2. Choose **New → Blueprint** and connect this GitHub repository.
3. Select the `main` branch and apply the Blueprint. It uses the Singapore region.
4. Wait for the first deployment and note the generated `https://...onrender.com`
   address.

### 2. Add the private Streamlit secrets file

1. In the new Render service, open **Environment → Secret Files → Add file**.
2. Set the file name to exactly `secrets.toml`.
3. Copy the complete TOML contents from the existing GTR Streamlit Cloud
   **Manage app → Settings → Secrets** into the Render secret file. Do not paste
   credentials into GitHub, issues, logs or chat.
4. In the `[auth]` section, change only `redirect_uri` to:
   `https://YOUR-RENDER-SERVICE.onrender.com/oauth2callback`
   Replace the host with the actual Render address from step 1.
5. In Google Cloud Console → Google Auth Platform → Clients, add that same
   `/oauth2callback` address to the existing OAuth web client's **Authorized
   redirect URIs**. Keep the current Streamlit callback registered while testing.
6. Save the secret file and redeploy/restart the Render service.

The Docker startup script copies this mounted secret file into Streamlit's runtime
configuration directory when the container starts. The file is excluded from the
Docker build context and is not committed to this repository. The current app
continues to use the same Google sign-in, allowlist/public-beta settings, Supabase
quota configuration and provider keys.

### 3. Test before changing the public address

Test Google sign-in, owner access, the Owner Control Centre, Supabase quota checks,
link checking, message checking, file hashing and any configured provider/API
integrations on the Render `onrender.com` address. The Streamlit Community Cloud
deployment remains available as a backup during this test.

### 4. Connect your own domain

After registering a domain you control, open the Render service's **Settings →
Custom Domains**, add the root domain or its `www` host, and follow the exact DNS
records Render displays at your domain registrar. Render provisions and renews TLS
certificates automatically and redirects HTTP to HTTPS. After DNS is verified,
change the `[auth].redirect_uri` in the Render secret file to the final canonical
domain's `/oauth2callback` address and add that exact URI to the Google OAuth
client's **Authorized redirect URIs**. Test sign-in again before sharing the
custom domain.

Render documentation:
- https://render.com/docs/custom-domains
- https://render.com/docs/configure-environment-variables
- https://render.com/docs/docker-secrets
- https://render.com/docs/free

## Integrations
URLhaus, ThreatFox, optional AbuseIPDB and optional VirusTotal.
Check provider API terms, rate limits, attribution and commercial permissions before charging customers.

## Limitations
No match is not proof of safety. Risk scores are preliminary triage, not probabilities. GTR has Google sign-in and session-only investigation history, but no self-service account deletion or persistent case-management system. The Personal Data Leak Check stores only the report entitlement, purchased credit balance and payment-link reference; report results remain in the browser session. It does not execute files, block websites or monitor devices continuously. Security, privacy, provider-licensing and legal reviews are required before commercial use.


## Security status — public-beta hardening

GTR uses Google OpenID Connect and requires a verified Google email. The application
then applies its owner/allowlist permissions. Public registration is opt-in and must
remain disabled until the base quota, public-beta attempt-limit and per-tool
entitlement migrations have all been applied and verified.

Current safeguards in code:
- Google OIDC sign-in and verified-email checks run before investigation tools are shown.
- Server-side Supabase operations now require a current `sb_secret_` key or a legacy
  JWT whose decoded role claim is `service_role`. A public anon/publishable key is rejected.
- Supabase privileged tables use Row Level Security and revoke public/anon/authenticated
  access in the supplied SQL migrations.
- Public registration fails closed unless the database confirms the daily attempt
  tables and the per-tool entitlement table/RPCs through `gtr_public_beta_limits_ready()`.
- Streamlit CORS and XSRF protection are explicitly enabled; static file serving is
  disabled; upload size is capped at 20 MB and websocket message size at 50 MB.
- Uploaded files are size-checked, hashed in memory and never executed or written to
  disk by the file hash routine. Filenames are reduced to safe, single-line labels.
- Razorpay credit issuance is based on server-side payment-link verification.
- Runtime secret-file copying uses a restrictive umask and file permissions.
- GitHub Actions run Python tests, dependency auditing, CodeQL and Gitleaks scans. Gitleaks checks the current tree and all reachable Git history; its only allowlist entry is one exact, non-functional legacy test placeholder in `tests/test_auth_utils.py`.

Required owner actions before enabling public registration:
1. In Supabase SQL Editor, run `database/supabase_daily_quota.sql` first.
2. Run `database/public_beta_attempt_limit.sql` second.
3. Run `database/per_tool_free_entitlements.sql` third. Re-run it after updates
   so that `gtr_public_beta_limits_ready()` verifies all per-tool RPCs.
4. In Render Secret Files, ensure `[rate_limit].secret_key` is a server-side Supabase
   service-role secret (`sb_secret_...` or a legacy service_role JWT), never the anon key.
5. Keep `[gtr_access].public_registration = false` until the migration readiness check
   passes and the owner has reviewed the daily attempt limits and per-tool allowances.
6. Enable multi-factor authentication for the Google owner account, GitHub account and
   Render account. Restrict who can change secrets, deployments and billing.
7. Rotate any credential that may have appeared in a public commit, issue, log or screenshot.

Known dependency advisory:
The dependency audit currently allows a narrowly documented exception for
CVE-2026-137940 because the advisory lists Pillow versions through 13.0.0 as affected
and no patched version was published in the advisory at the time of this review.
The issue concerns ImageMath integer division/modulo on specially crafted mode-I TIFF
data; GTR's current file-hash flow does not call Pillow ImageMath. Keep monitoring the
advisory and remove the exception when a fixed dependency is available. This is a
documented residual dependency risk, not a clean bill of health.

GTR has not undergone an independent penetration test, live infrastructure review or
formal privacy/security certification. Do not use it for confidential investigations
or claim it is unhackable. A public GitHub repository exposes source code, not write
access to the deployed service. Never commit secrets to the repository.


## Google-only sign-in (required)

GTR requires Google OpenID Connect sign-in before any investigation tools are shown.
Only Google identities with a verified email address are accepted. The application
uses Streamlit native OIDC authentication; GTR does not collect or store Google passwords.

### 1. Create a Google OAuth web client

1. Open https://console.cloud.google.com/auth/overview and select or create a Google Cloud project.
2. Configure Google Auth Platform Branding and Audience.
3. Choose External audience if you want personal Gmail and Google Workspace users.
4. For initial testing, keep the audience in Testing and add your own Google account as a test user.
5. Open Clients → Create client → Web application.
6. Under Authorized redirect URIs, add this exact URI:
   `https://global-threat-radar.streamlit.app/oauth2callback`
7. Create the client and copy its Client ID and Client secret into a password manager.

### 2. Add Google OIDC settings to Streamlit Secrets

Open the GTR app in Streamlit Community Cloud → Manage app → Settings → Secrets.
Add the following block, replacing all placeholders. Generate a strong random cookie secret
with a password manager. Never put these values in GitHub or send them in chat.

```toml
[auth]
redirect_uri = "https://global-threat-radar.streamlit.app/oauth2callback"
cookie_secret = "REPLACE_WITH_A_LONG_RANDOM_SECRET"
client_id = "YOUR_GOOGLE_OAUTH_CLIENT_ID"
client_secret = "YOUR_GOOGLE_OAUTH_CLIENT_SECRET"
server_metadata_url = "https://accounts.google.com/.well-known/openid-configuration"
```

Save the secrets and reboot the app. Then sign in with Google.
During initial testing, make sure your Google account is listed in Google Auth Platform → Audience → Test users.

### 3. Allow all Google accounts

When the login test succeeds, change the Google Auth Platform audience status from Testing to Published
to allow external Google accounts to authenticate. Google may require additional consent-screen
configuration or verification depending on the project and requested scopes.

### 3. Configure the owner and approved users

Add this separate section to the same Streamlit Secrets file. The owner is the only account
with access to the Owner Control Centre. Public registration is disabled unless you explicitly
turn it on.

```toml
[gtr_access]
owner_email = "YOUR_OWNER_GOOGLE_EMAIL"
allowed_emails = []
public_registration = false
```

For invite-only use, add each exact Google email address to `allowed_emails`.
For the public beta, complete the Supabase quota and attempt-limit setup first, then change
`public_registration = true`. That permits any verified Google email to sign in; it does not
remove the daily investigation limits. Do not add email addresses in Python source code or
commit secrets to GitHub. Make these changes in Streamlit Community Cloud → Manage app →
Settings → Secrets.

### Account behaviour and limitations

- New users are identified automatically on their first successful Google sign-in.
- Returning users sign in with the same Google account.
- GTR does not provide email/password registration or password reset.
- GTR requires Google's `email_verified` claim to be true and a stable Google subject identifier.
- This initial login layer does not yet provide paid subscriptions, team roles or a persistent user-profile database.
- Streamlit OIDC authenticates users; application-level authorization, shared rate limits and abuse monitoring remain separate security tasks.

## Free check entitlements and daily abuse caps

Every non-owner account receives **one successful free check per verified Google
email, per tool, for the lifetime of that account**:

- **Check a link:** one completed link check.
- **Check a message:** one completed message review.
- **Check a file:** one completed file check.
- **Advanced IOC:** one completed investigation shared across its IP/website, CVE,
  hash, upload, malware-family and filename tabs.
- **Personal Data Leak Check:** one separate free report, managed by
  `database/personal_exposure_payments.sql`. Additional exposure reports can be
  purchased as report credits.
- **Scam News:** free to browse without a check allowance.

An incomplete or failed check does not consume that tool's lifetime allowance.
Its temporary reservation is released; interrupted reservations expire after
30 minutes. Clearing browser data or signing in again with the same Google
account does not reset an entitlement. The verified Google email is the
entitlement key.

Separate anti-abuse limits remain in force: at most **5 check attempts per
Google account per India calendar day** and **100 attempts across the public
beta per India calendar day**. These are attempt caps, not daily free-check
allowances. A user can retry a failed check, subject to those caps.

The optional Personal and Business subscriptions currently support GTR but do
not add investigation allowances or paid-only tools. The Data Leak Check has
its own paid report-credit packs. After a user's free allowance for another
tool is used, that tool's free check cannot be repeated on that Google account
under the current beta rules.

### Set up Supabase

Run the following scripts in order from Supabase Dashboard → SQL Editor:

1. `database/supabase_daily_quota.sql` — creates the private quota schema and
   base reservation functions.
2. `database/public_beta_attempt_limit.sql` — creates the per-account and
   global daily attempt counters.
3. `database/per_tool_free_entitlements.sql` — creates the permanent per-tool
   entitlements and the readiness check required before public registration.

In Supabase **Project Settings → API Keys**, copy the **Project URL** and create
or copy a **Secret key** (starts with `sb_secret_`). Keep this key private; it
grants elevated server-side access.

In Render Secret Files, add:

```toml
[rate_limit]
supabase_url = "https://YOUR_PROJECT_REF.supabase.co"
secret_key = "YOUR_SUPABASE_SECRET_KEY"
```

Save and let the app restart. Do not paste the Supabase secret key into GitHub
or chat. Public registration fails closed until the application can verify the
attempt-limit and per-tool entitlement migrations. The database stores the
verified Google email, tool key and reservation/completion timestamps—not
searched indicators, pasted message text, files or report contents.

## Automatic red-threat email alerts

When a **complete** investigation is classified as `Reported / suspicious`, GTR can
send a notification to the signed-in user's verified Google email address. The email
contains the indicator, the source names, their returned results and their details.
It clearly states that source evidence is not proof of infection.

Incomplete reports do not send an alert. A missing or failed email service does not
hide or invalidate the completed investigation; the red result remains visible in GTR.
A Resend idempotency key based on the daily investigation reservation helps prevent
duplicate notifications if the same send is retried.

### Configure Resend

1. Create an account at https://resend.com/.
2. Verify a sending domain you control in the Resend dashboard. Add the DNS records Resend supplies and wait until the domain is verified.
3. Create an API key with **Sending access** only, restricted to your verified sending domain. This key is sufficient for transactional email and cannot read your Resend account's other resources.
4. In Streamlit Community Cloud → GTR → **Manage app → Settings → Secrets**, add:

```toml
[alerts]
enabled = true
resend_api_key = "re_YOUR_SENDING_ONLY_KEY"
from_email = "GTR Alerts <alerts@your-verified-domain.com>"
```

Use an address on the verified domain in `from_email`. Keep the API key only in Streamlit Secrets; never commit it to GitHub or share it in chat. See Resend's [email API documentation](https://resend.com/features/email-api) and [API key permissions](https://resend.com/docs/dashboard/api-keys/permissions).

GTR sends one alert to the user's verified Google email for each completed red investigation.
The email service receives that recipient address, indicator and source evidence so it can
deliver the message. Do not investigate confidential indicators unless your organisation
permits sharing them with the configured email service.


## Added investigation capabilities

### CVE vulnerability intelligence
The Investigate page includes a CVE lookup using the public CISA Known Exploited Vulnerabilities (KEV) catalogue and FIRST Exploit Prediction Scoring System (EPSS) API. A CISA KEV match means the CVE is listed as known exploited; it does not prove your systems are affected. EPSS is a probability estimate for prioritisation, not proof of exploitation or compromise. GTR does not test whether your installed software versions are vulnerable. Both sources must return a complete result before the one-time Advanced IOC allowance is consumed.

### Domain infrastructure context
Domain and URL investigations include a short-lived cached snapshot of A, AAAA, MX, NS, TXT and CAA DNS records through Cloudflare DNS over HTTPS. These records are informational context only. The queried hostname is sent to Cloudflare. Do not use this feature for confidential internal hostnames.

### Optional urlscan.io website sandbox
The owner may configure a urlscan.io API key in Streamlit Secrets:

```toml
[urlscan]
api_key = "YOUR_URLSCAN_API_KEY"
```

A user must explicitly tick the consent checkbox and click **Submit unlisted website scan**. GTR never submits URLs automatically and requests unlisted visibility. Unlisted does not mean private: anyone with the result link may be able to view it. Do not submit URLs containing passwords, session tokens, personal data or confidential query parameters. GTR currently submits the scan and provides its result link; it does not poll for completion or parse the sandbox report. See the [urlscan quickstart](https://docs.urlscan.io/guides/quickstart) and [API best practices](https://docs.urlscan.io/pages/api-best-practices).

### Report export and session watchlist
- Each investigation can be downloaded as a structured JSON report.
- Indicators can be added to a session-only watchlist and exported as CSV.
- The watchlist is not persistent, does not run scheduled checks and is cleared when the browser session ends.

### Capabilities still requiring separate engineering
GTR does not execute uploaded files, provide endpoint antivirus, monitor devices continuously, automatically block traffic, run incident response actions or perform scheduled background monitoring. A malware sandbox requires a separate isolated analysis environment and careful operational security; do not execute unknown files on the Streamlit server.


## Owner account — unlimited investigations

The designated owner account (the email in `[gtr_access].owner_email`) has unlimited investigations and is exempt from the one-time per-tool free entitlements. The owner can access the dashboard even while the Supabase entitlement service is not configured. Other approved users require the shared Supabase entitlement database. This exemption does not increase third-party provider API quotas or remove provider-side rate limits.


## Consumer-first interface

The default GTR experience is designed for everyday users, not cybersecurity specialists.
The home screen gives three clear starting points: **Check a link**, **Check a message** and
**Check a file**. Technical investigations, saved indicators, information sources and CVE
lookups remain under **More tools**.

The message checker is a simple warning-sign review. It looks for text patterns such as
requests for OTPs or PINs, pressure to act quickly, payment/refund requests, unexpected
prizes, KYC prompts, remote-access requests and shortened links. It is not an AI detector
and it cannot establish that a message is genuine or fraudulent. It runs within the GTR
application and does not forward the pasted message to external threat-intelligence
providers. Users should still avoid pasting passwords, OTPs, PINs or sensitive banking data.

GTR currently does not provide a reliable phone-number reputation lookup. Users should
not interpret the message checker as verifying the sender's identity or phone number.


## Interpreting no-match results and AMTSO tests

For ordinary users, the main result uses neutral wording: **No matching threat reports were returned by the sources GTR checked.** This is not a safety certificate and does not mean the site was actively tested or blocked in the browser.

GTR recognises the official AMTSO phishing-test page at `amtso.org` when its path identifies the phishing feature-settings test. AMTSO states that this page contains no malicious content, but compatible anti-malware products are expected to detect/block it as a controlled test of their anti-phishing feature. GTR checks threat-intelligence records and is not a browser-based blocking product. See the [official AMTSO test explanation](https://www.amtso.org/feature-settings-check-phishing-page/).

Provider-by-provider records, DNS information, and other specialist context are available under **View technical details** rather than being shown as the first thing everyday users see.


## Website behaviour analysis (urlscan.io)

GTR can now go beyond a reputation-database lookup when the owner configures
`[urlscan]` `api_key` in Streamlit Secrets. After ordinary link checks, a user
can explicitly request **Analyse how this website behaves**. GTR submits the
link to urlscan.io with **unlisted** visibility, then lets the user manually
retrieve the finished report. urlscan says results may take at least 30 seconds
to become available and the result API returns HTTP 404 while a scan is still
processing. GTR therefore uses a separate **Retrieve website behaviour report**
button instead of rapid automatic polling.

The consumer-facing summary can show the final website reached after redirects,
page title and HTTP status, contacted domains and IP addresses, download count,
detected categories and brand references, plus urlscan's score (documented from
-100 to +100). It can also indicate whether the page contains form fields commonly
used for passwords or payment details. Such fields are common on legitimate
login and checkout pages too; they are not proof of phishing.

GTR deliberately does not display captured cookies, session tokens, page response
bodies or other potentially sensitive browser data. The full unlisted report link
opens on urlscan.io. Unlisted scans are not private: anyone with the result link
may be able to view the report. Never submit confidential URLs, password reset
links, private documents or links containing access tokens. Only scan URLs you
are authorised to check. GTR's summary is one remote-browser visit, not a
guarantee that every behaviour or future version of a site has been detected.

References: [urlscan quickstart](https://docs.urlscan.io/guides/quickstart),
[scanning/result API documentation](https://docs.urlscan.io/apis/urlscan-openapi/scanning),
[Result API field reference](https://docs.urlscan.io/pages/result-api-reference),
[API best practices](https://docs.urlscan.io/pages/api-best-practices).


## Public release readiness — India

GTR is currently a **free public-beta candidate**, not a production/commercial cybersecurity service. Payment processing is not enabled in the current main branch. Public registration is opt-in and is disabled until the owner adds `public_registration = true` to Streamlit Secrets.

The public-beta attempt-limit migration and the per-tool free-entitlement migration must be applied after the original quota script. Each verified Google account receives one successful free check per tool (Link, Message, File and Advanced IOC), while Personal Data Leak Check uses its separate one-free-report entitlement. Failed or incomplete checks do not consume an entitlement. Daily anti-abuse limits remain at five attempts per account and 100 attempts across the public beta. The application fails closed for non-owner users when Supabase is unavailable or the required migrations are missing.

### Separate meanings of "public"

- **Streamlit app visibility:** in Community Cloud → Manage app → Settings → Sharing, choose public/searchable if the app is to be discoverable.
- **Google authentication:** the Google OAuth consent audience must be External and published rather than Testing-only if general Google accounts are to sign in.
- **GTR account access:** `[gtr_access].public_registration = true` lets any verified Google email through the GTR allowlist gate. It remains false unless the owner changes it. When enabled, new non-owner users land on Home and can use the free beta; Plans & billing remains an optional navigation item.
- **Investigation access:** non-owner users need the Supabase base quota, public-beta attempt-limit and per-tool entitlement migrations.

### Legal, privacy and hosting review before broad commercial launch

India's DPDP Act and Rules have staged commencement dates. The MeitY Gazette notifications specify that selected provisions/rules commenced on publication, Rule 4 after one year from 13 November 2025, and the main group of provisions/rules after eighteen months. Do not assume that a single publication date makes every obligation effective at once; obtain current legal advice on the operator, data, purposes and applicable dates.

CERT-In's 28 April 2022 Directions specify log-retention and reporting requirements for the categories of organisations covered by those directions, including a rolling 180-day log requirement within Indian jurisdiction. GTR's current Streamlit Community Cloud hosting and existing quota metadata have not been assessed for those requirements or Indian data-location suitability. Confirm applicability and hosting suitability with qualified counsel/security professionals before treating GTR as a production service.

Official references:
- [DPDP Act commencement notification, 13 November 2025](https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf)
- [Digital Personal Data Protection Rules, 2025](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf)
- [CERT-In Directions under Section 70B](https://www.cert-in.org.in/Directions70B.jsp)
- [Streamlit Community Cloud sharing controls](https://docs.streamlit.io/deploy/streamlit-community-cloud/share-your-app)

Before charging users or making production security claims, complete a legal/privacy review, define a retention and deletion schedule, establish incident handling and contact details, confirm provider commercial permissions, and conduct an independent security assessment.

## International payment enquiries

GTR can collect manual payment enquiries from customers outside India while international recurring-payment eligibility is being confirmed.

1. Run `database/international_payment_requests.sql` once in the same GTR India Supabase project after the quota and Razorpay migrations.
2. The customer signs in with a verified Google account and opens **Plans & billing**.
3. Under **Outside India? Request payment instructions**, the customer submits their country/region, preferred plan and an optional short note. Their verified Google email is attached automatically.
4. The request is stored in the service-role-only `public.gtr_international_payment_requests` table. GTR does not collect card numbers, CVV, bank details, passwords or OTPs.
5. The GTR owner reviews requests in **Owner Control Centre → International payment enquiries**, contacts the customer manually, and updates the enquiry status.
6. The owner should check the inbox regularly. No automatic email notification is sent for a new enquiry in this first version.

**Important:** An enquiry is not a payment, subscription or access approval. Marking a request as paid is only an administrative note and does not unlock paid features or change the user's access. Verify funds in the payment provider/bank before marking it paid. The current Personal and Business plans do not yet include separate paid-only features or increased investigation allowances.

## Razorpay monthly subscriptions — GTR Personal and Business

GTR's first Razorpay integration uses **Razorpay Subscriptions** and hosted subscription links.
The configured prices are **₹150/month for Personal** (equivalent to ₹5/day on a 30-day basis; billed monthly) and **₹1,500/month for Business**.
Checkout is created on the server for the verified Google account. The Razorpay Key Secret is
never sent to the browser or stored in GitHub.

### Before enabling checkout

1. Create and activate a Razorpay merchant account. Complete the account checks Razorpay requires.
2. In Razorpay Dashboard, switch to **Test Mode** and generate a Test Key ID and Test Key Secret.
3. Under Subscriptions, create two reusable plans:
   - GTR Personal: INR 150, billing period Monthly, interval 1.
   - GTR Business: INR 1,500, billing period Monthly, interval 1.
4. Copy each plan ID. Test-mode plan IDs are different from live-mode plan IDs. If you previously created a ₹59 Personal plan, create a new ₹150 monthly plan and replace `personal_plan_id` with its new plan ID in Render.
5. In Supabase SQL Editor, run `database/razorpay_subscriptions.sql` after the existing daily quota migrations.
6. In Render → `global-threat-radar` → Environment → Secret Files, edit `secrets.toml` and add:

```toml
[razorpay]
key_id = "rzp_test_YOUR_TEST_KEY_ID"
key_secret = "YOUR_TEST_KEY_SECRET"
personal_plan_id = "plan_YOUR_TEST_PERSONAL_PLAN_ID"
business_plan_id = "plan_YOUR_TEST_BUSINESS_PLAN_ID"
```

Keep the existing `[auth]`, `[gtr_access]` and `[rate_limit]` sections unchanged.
The `[rate_limit]` section must point to the Supabase project where the subscription table
was created and use its server-side secret key. Never paste keys into GitHub or chat.

### Test the checkout flow

1. Save the Render Secret File and wait for the deployment to become Live.
2. Sign in to GTR with a verified Google account that is not already on the free allowlist.
3. GTR will show the Plans & Billing page. Select Personal or Business and create a subscription link.
4. Open the hosted Razorpay link and complete a Test Mode subscription authorisation using Razorpay's test payment details.
5. Return to GTR and click **Refresh subscription status**. GTR checks the subscription directly against Razorpay; paid access is granted only when Razorpay reports `active`.
6. In Plans & Billing, test cancellation. GTR requests cancellation at the end of the current billing cycle.

The first integration sets `total_count` to 120 monthly billing cycles (a maximum 10-year term).
Customers can request cancellation at the end of the current billing cycle. Razorpay's
subscription status is fetched server-side when the signed-in account loads GTR and when
the customer refreshes billing status.

### Important launch limitations

- **Do not switch to Live Mode yet.** First complete test transactions, verify failed/abandoned payment behaviour, confirm cancellations and refunds, and review the applicable legal, tax, privacy and consumer disclosures.
- This initial version uses live Razorpay API status checks on app load/refresh; it does not yet have a dedicated Razorpay webhook receiver. Add and test webhook events such as `subscription.activated`, `subscription.charged`, `subscription.pending`, `subscription.halted` and `subscription.cancelled` before a broad production launch.
- The Personal and Business prices are configured, but separate usage allowances have not yet been implemented. Both paid plans currently remain subject to the existing GTR daily investigation policy.
- Business multi-user seats, team administration, consolidated invoices and usage dashboards are not included in this first payment release.
- Razorpay may require merchant approval, subscription-product enablement and recurring-payment method configuration. Card/UPI AutoPay availability is controlled by Razorpay and the customer's bank/payment provider.
- Do not promise or sell services that are not implemented. Complete provider commercial-permission checks and an independent security/privacy review before public commercial launch.

Razorpay documentation:
- [Subscriptions overview](https://razorpay.com/docs/payments/subscriptions)
- [Subscription integration guide](https://razorpay.com/docs/payments/subscriptions/integration-guide)
- [Subscription states](https://razorpay.com/docs/payments/subscriptions/states)
- [Subscription webhook events](https://razorpay.com/docs/webhooks/subscriptions)

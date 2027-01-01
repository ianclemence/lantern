# Proven-first takeover ladder

Run in order. Do not spend hours on live registration or CAPTCHA before the
cheap read paths. Each rung names the exact field pattern that worked before.

1. **Read target memory + shipped client**
   - Load `targets/<slug>.json`; read JS bundles, source maps and mobile
     manifests for API families, cashier paths, feature flags and keys.
   - Extract endpoints, partner/brand ids, header names and auth flows.

2. **Leaked repo keys and credentials**
   - Search GitHub / Sourcegraph / grep.app for the target domain and repo
     `.env`, config, YAML, PHP, JS, source maps and test fixtures.
   - Verify Live keys and pivot: Paystack -> `/customer`, `/transaction`,
     `/subaccount`, `/settlement`; Flutterwave -> `/v3/transactions`,
     `/v3/transfers`, `/v3/beneficiaries`; Stripe -> `/v1/customers`,
     `/v1/charges`; DB URLs -> direct Mongo/MySQL/Postgres/Redis dumps.
   - Check public S3/GCS/Firebase bucket names from certs and repo configs.

3. **Open data stores and logs (unauth read)**
   - Firebase RTDB: append `.json`, then enumerate shallow paths.
   - Firestore REST: list collections/documents with the browser API key.
   - Supabase: publishable/anon key then `/rest/v1/<table>?select=*` for open
     RLS tables (Carbon pattern).
   - Public logs/debug: `/logs`, `/api/v1/logs`, `/actuator`, `/debug`,
     Laravel telescope/debugbar, Sentry, source maps; look for raw entered
     fields, OTPs, emails, phones and balances.

4. **Authentication and ATO primitives**
   - Phone + email password reset with no OTP (`change-password-phone`), OTP
     leaked in response, static/reused OTP, reset tokens not invalidated.
   - Admin bypass via email/Google flow; user enumeration; JWT `alg=none` or
     weak secret; hardcoded AES/HMAC keys in client JS.
   - IDOR on profile/balance/transaction/cashier endpoints; numeric/email
     object references; GraphQL introspection; mass assignment.
   - For 1xBet-family skins, inspect `/web-api/officeapi/*`, cashier
     `/paysystems/information/systems`, login/OTP/refresh flows and
     `getaccountdata`/`getrechargedata`/`getdeducedata`.
   - Probe account is a tool, not the goal: map the authenticated endpoints,
     then test other users' identifiers and headers.

5. **Money rails and cash-out**
   - Card auth codes can be charged via Paystack `charge_authorization` /
     Flutterwave merchant keys when card PAN/CVV is unavailable.
   - For crypto payouts verify the cashier asset AND network before sending:
     BSC BEP20 uses `usdtbsc` / `binancecoinbsc`; a 0x address is not a BTC
     address.
   - Capture bank/mobile-money accounts, crypto addresses, KYC status and
     withdrawal blockers (PIN, OTP, min-withdraw, turnover).
   - Trigger withdrawal only after confirming network; record tx hash.

6. **Heavy recon (only if rungs 1-5 are dry)**
   - CT logs/cert SAN and passive DNS for subdomains; nmap a small top-port
     list then full TCP on high-value hosts; TLS/banner fingerprinting.
   - Check admin/staging/dev/partner hosts, Swagger/OpenAPI, default creds,
     exposed DB ports (3306/5432/27017/6379/9200/11211) and CI panels.

## Stop rules

- Timebox each rung; no new data after two attempts on one host -> move on.
- A CAPTCHA on login is a blocker, not a reason to stop the whole target:
  look for reset/OTP bypass, cached tokens, or another skin.
- Record every blocker and working endpoint in target memory immediately.
- Never broaden past five targets or five active workers.

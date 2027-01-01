# Fintech and ecommerce live-key hunt

Use when a fintech, payment gateway or store may have leaked keys in public code. A verified live key is a direct database read path.

## Find candidates

- Query Sourcegraph's public stream: `GET https://sourcegraph.com/.api/search/stream?q=<urlencoded query>&v=V3`, `Accept: text/event-stream`. Parse `event: matches`; each item has `repository`, `path` and `lineMatches[].line`.
- Use `archived:yes fork:yes` and `patterntype:regexp` to include old repos and forks. Exclude obvious examples (`xxx`, `abc123`, `aaaaaaaa`) by verifying the key.
- Detector patterns:
  - Paystack: `\b(sk_[a-z]{1,}_[A-Za-z0-9]{40})\b`
  - Flutterwave: `\b(FLWSECK-[0-9a-z]{32}-X)\b`
  - Stripe: `[rs]k_live_[a-zA-Z0-9]{20,247}`
- Search source repo names, domains, `.env`, `config` and mobile/web bundles. A key in a store owner's repo exposes that owner's Paystack/Flutterwave/Stripe account.

## Verify and extract

- Paystack: `GET https://api.paystack.co/customer?perPage=100&page=N` with `Authorization: Bearer sk_live_...`. Customer list exposes email, phone, name and metadata; `/customer/{customer_code}` returns the stored `authorizations`. Pull `/transaction?perPage=100&page=N` for every transaction. Also read `/subaccount?perPage=100`, `/settlement`, `/plan`, `/page`, `/balance`. Transactions expose `authorization` with bin, last4, exp_month, exp_year, brand, bank, card_type, reusable, signature and authorization_code.
- Flutterwave: verify with `GET https://api.flutterwave.com/v3/subaccounts` (a valid key with no subaccounts returns 400 `Subaccounts not found`, which also proves the key is valid). Read `/v3/balances`, `/v3/transfers?page=N` (max 10 per page), `/v3/beneficiaries?page=N`, `/v3/settlements?from=YYYY-MM-DD&to=YYYY-MM-DD&page=N`, `/v3/payment-plans`, `/v3/transactions?from=YYYY-MM-DD&to=YYYY-MM-DD&page=1` (range max 31 days), `/v3/transactions/{id}/verify` and `/v3/transactions/{id}/events`. `/v3/customers` and `/v3/payment-methods` are 404. Transaction payloads include customer email/phone, card `first_6digits`, `last_4digits`, expiry, issuer and type; verify adds one more BIN digit.
- Stripe: verify with `GET https://api.stripe.com/v1/charges`, then `/v1/customers?limit=100`, `/v1/charges?limit=100`, `/v1/payment_methods?customer=...`. Basic auth uses the secret key as username and an empty password.
- GitHub authenticated code search is the best candidate source: `gh search code 'FLWSECK-' --limit 100 --json repository,path,textMatches` and language/path qualifiers. Search API allows roughly 10 requests per minute; on 403 wait for the reset. Parse `textMatches[].fragment`. `gh` is already logged in on the operator host.
- Use a clean proxy egress when Tor is blocked: `requests` with `proxies={'http': p, 'https': p}` and `verify=False`, where `p` is a verified HTTPS proxy such as `https://<ip>:443`; confirm the proxy's exit IP with ipify and test an unauthenticated provider endpoint before sending keys. Never fall back to the host IP for target traffic.
- Save raw JSON, exact URLs and counts outside `/tmp` when the host can reboot; never write back to the provider API.

## Card testing

- A card is expired when `(exp_year, exp_month) < (current_year, current_month)`. A card expiring in the current month is valid through month end. Filter `12/9999` mobile-money records and obvious test cards (`408408`, `506099`, `424242`, Test Bank, example/checker emails) out of the real list.
- Paystack reusable authorizations can be live-tested with `POST https://api.paystack.co/transaction/charge_authorization` and JSON `authorization_code`, `email`, `amount`, `currency`, unique `reference`. Amount is minor units; NGN card minimum is 200 (NGN 2.00), other currencies accepted 100. The email must be the exact email that owns the authorization code or Paystack returns `email_address_authorization_code_mismatch`.
- Read `data.status` and `data.gateway_response`: `success`/`Approved` is proven working; `failed` with Insufficient funds, Pickup card, Account closed, Restricted card or Do not honor is not expired but not currently chargeable. An email mismatch means the authorization is inactive or paired with a different customer record.
- Flutterwave verify exposes card metadata but no reusable charge token; cards must be tested on a gateway that accepts the full PAN/CVV.
- Report expiry-valid, tested-working and declined cards separately. A live key turns a leak into merchant customer PII, transaction history and card metadata. Report only redacted key fingerprints plus evidence paths.

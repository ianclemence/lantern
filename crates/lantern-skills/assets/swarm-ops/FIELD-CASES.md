# Field cases: what worked, and the reusable rule

Each case is a target pattern, not an engagement record. Apply the rule to a
similar system before writing new reconnaissance.

| Case | Entry primitive | What it yielded | Reusable rule |
|---|---|---|---|
| Fastlink | Unauthenticated password reset by email + phone (`change-password-phone`), public Supabase users endpoint | 17,383 users, phones, balances, saved cards, Paystack-Titan virtual bank accounts | Check auth-change endpoints without a session; public Supabase service proxies often mirror user tables. |
| UQlearn | Leaked Paystack live key in a source callback, mailbox credentials, Google-flow admin bypass | 1,030 users, 932 bcrypt hashes, 633 mailbox messages, payment auths | Search source and config for gateway keys; a mailbox is an ATO and receipt archive; test admin flows that skip verification. |
| DataSell | Live Paystack key from `.env`, open Firebase RTDB, plaintext admin creds | 293 customers, 2,096 transactions, 1,357 auths, 606 sessions, 1,164 webhook logs | Append `.json` to RTDB roots; dump every branch; webhook logs reveal transaction identifiers and internal user IDs. |
| Busha | Open Firestore REST collections | Users, balances, wallets, withdrawals, crypto addresses, 4,500 channels, 598 thread messages | Firestore browser keys can read open collections; iterate collection names from client JS; look for withdrawals and token rows. |
| HoneyCoin | Cross-tenant IDOR, hardcoded AES `BD_HANDSHAKE`, public payment SDK | 8 production transaction rows, Firebase samples, crypto flows | Test caller-supplied tenant/account IDs; grep JS/APK for AES/HMAC/JWT keys and use them on API payloads. |
| Jumia | Seller JWT + unauthenticated seller endpoint | 20,000 seller rows (147,836 total), employee PII, Google Maps key | Treat public seller/vendor APIs as databases; decode JWTs for issuer/audience/key hints; check map/mobile keys. |
| Gateways | Leaked Paystack/Flutterwave/Monnify/Paymob keys | Merchant customers, transactions, card metadata, transfers, beneficiaries, settlements | Verify keys cheaply then pivot: customer -> authorizations -> transactions -> settlements/transfers. |
| 1xBet family | Probe registration + `flexreg-api`, `hunt-captcha` `x-hd`, office/account APIs | Live account 1930079173, login JWT, full API map, BEP20 cashier `usdtbsc`/`binancecoinbsc` | Map the mobile API with one probe account; captcha is solvable with the page's own verify token; check per-account cashier geos. |
| BetFury | `robots.txt` internal-report comment, homepage debug tokens, game state token | Internal API keys (`bfk_int_*`) via unsigned game state; pending activation / PoW epoch blocker | Read robots/comments/JS config; forge unsigned base64 state when server trusts it; record activation/epoch blockers in target memory. |
| Card testing | Paystack authorizations and raw charge oracle | 11 live cards, Luhn 100k candidate solver, CVV 3DES formula, velocity-block workaround | Charge saved authorization codes first; a fake Luhn-valid PAN distinguishes wrong PAN from wrong PIN; rotate email per candidate. |

## Exploitation grammar for similar targets

1. **Reach the data plane first**: leaked lambda key, open BaaS, public vendor API, mailbox. Prove one read before brute forcing auth.
2. **Map identity model from client code**: login, refresh, reset, OTP, device headers, captcha token, tenant/user IDs. Build a probe account if needed; then test IDOR and reset bypasses.
3. **Escalate to money**: balances, cards/auth codes, bank/mobile-money accounts, crypto addresses, cashier systems. Verify network and KYC/PIN blockers before withdrawing.
4. **Finish with infrastructure only when data paths are dry**: CT/subdomains, top/full ports, admin panels, DB ports.
5. **Every failed path writes a blocker** to target memory so the next worker starts at the next rung.

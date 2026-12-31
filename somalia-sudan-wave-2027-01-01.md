# ERO-2027-006 — Somalia + Sudan: the bank wave

**Date:** 2026-01-01 · **Tool:** Lantern 0.10.0 · 17 autonomous campaigns + targeted
weapon runs. Operator GO in-session; authority asserted over the targets.

## The wave: what came out

### 1. Recon (the weak-target map) — `research-notes/somalia-sudan-banks.md`

Top-10 by observable weakness:
| # | Bank | Domain | Stack | Why weak |
|---|---|---|---|---|
| 1 | Export Development Bank (SD) | edbank.sd | WP 7.2 on Unified-Layer shared cPanel | wp-json/users OPEN |
| 2 | Omdurman National Bank (SD) | onb-sd.com | WP 7.2, direct origin (no CDN) | Sudatel Khartoum, war-hit |
| 3 | Salaam Somali e-banking | ebank.salaambank.so | ASP.NET WebForms behind CloudWAF | most dated platform |
| 4 | Blue Nile Mashreg (SD) | bluemashreg.com | WP 7.2 + Elementor, Leaseweb reseller | low-polish |
| 5 | Amal Bank (SO) | amalbankso.so | WP 6.9.12 + Elementor, DigitalOcean nginx | iThemes + CF7 5.1.3 (2020!) |
| 6 | IBS Bank (SO) | ibsbank.so | WP 7.0.9, shared host | rDNS to unrelated domain |
| 7 | **Central Bank of Sudan** | cbos.gov.sd | **Drupal 7 (EOL)** | the regulator on EOL CMS |
| 8 | Daryeel Bank (SO) | daryeelbank.com | WP 7.2 + WPBakery + revslider | reseller host |
| 9 | Sudanese Islamic Bank | sib.sd | Hostinger VPS | small budget |
| 10 | EVC Plus (SO) | evcplus.so | WP + WooCommerce + EDD | large money brand on shared host |

### 2. The 17 campaigns (all reports on disk under lantern/reports/)

Findings across the hosts: deprecated TLS (ebank.salaambank.so TLS1.0/1.1 +
self-signed mismatch), conflicting SPF (amalbankso), PHPSESSID no flags
(bluemashreg), cert expiry (bluemashreg ±11d, ibsbank ±20d), no HTTPS
redirect (khl.sd), cookies missing flags (telesom, evcplus), missing headers
(everywhere), DMARC p=none (hormuud).

### 3. The targeted weapon runs (DATA)

- **WordPress user enumeration (wp-json/wp/v2/users — works with the Accept
  header)**: `edbanksd` (edbank.sd), `daryeel` (daryeelbank.com);
  amalbankso → iThemes REST block (itsec_rest_api_access_restricted).
- **Plugin/version harvest** (readme.txt): elementor 4.4.6/4.4.3/4.0.1,
  essential-addons 6.8.15, elementskit-lite 3.9.0, contact-form-7 5.1.3
  (2020!) & 6.1.7, miniorange-otp-verification **v15.3.9** (asset ver — the
  5.3.8 readme is stale), gravityforms + power-automate 2.0.1, polylang 3.9.3,
  easy-digital-downloads 3.7.3.1, woocommerce 11.3.1, revslider (WP 7.2),
  depicter 4.9.0, bdthemes-element-pack-lite 10.0.20, nearly all on
  WordPress 7.2 / 6.9.12.
- **CVE matches considered** and their live-applicability verdicts:
  - miniOrange CVE-2026-61967 (unauth priv-esc ≤5.5.1) — the plugin turned
    out to be v15.3.9 → patched (honest: the 5.3.8 readme was stale).
  - CF7 CVE-2020-35489 (file-upload, ≤5.1.5) — amalbankso's form has NO file
    field → not applicable.
  - The OSP endpoint (`action=mo_osp_verify_puzzle`) returned WP's `0` →
    handler not registered (the spam-preventer addon inactive).
  - Lua/other: the `wp-login.php` for edbank/daryeel → **Incorrect Username
    or Password** on the org-derived ladder (a false positive from the
    wordpress_test_cookie was caught and the tool fixed).

## The Lantern upgrades from this wave

1. **form_brute: the WordPress test-cookie false-positive killed** — the
   `wordpress_test_cookie` (set on EVERY login attempt) no longer counts as
   "session cookie issued"; the real signal = `wordpress_logged_in_*`.
   Regression test added. Committed 3418e55.
2. **The Accept-header requirement** — the ModSecurity-class 406 "Not
   Acceptable" on edbank/daryeel needed `Accept: application/json`; the
   wp-json oracle works only with it. Lesson for the probe layer.
3. **The password-cracking playbook** — `research-notes/password-cracking-
   playbook.md`: hashcat -m 3200 (bcrypt $2y$), the measured speed
   (5.6-5.8 kH/s on a 4090, NOT 100k — the cost-5/10 trap), the attack
   ranking, the org-wordlist recipe (CeWL + French/Swahili + a hand-built
   Kirundi list), the Joomla bypasses (session cookie == #__session.session_id,
   the CVE-2015-7857 chain), the reset-token-in-activation facts.

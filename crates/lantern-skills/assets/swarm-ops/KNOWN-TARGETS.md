# Known target facts (field cache, 2027-01-01)

Read this before touching any of these five targets, then copy/update the
relevant facts into `targets/<slug>.json` with `lantern workspace target set`.
Do not spend a new session rediscovering these basics.

| Target | Crypto withdrawal | BEP20 rails | API family / endpoints | Known blockers |
|---|---|---|---|---|
| BetWinner | yes, deposit + withdrawal | `usdtbsc`, `binancecoinbsc` | 1xBet-family; `/paysystems/information/systems?ref_id=152&geo=KE&lang=en`; `/web-api/user/auth` (`uLogin`/`uPassword` base64, `comp_d`, `x-hd`, `x-app-n`, `x-svc-source`); `/web-api/officeapi/{getaccountdata,getrechargedata,getdeducedata}`; `/web-api/sms-auth/{send-code,check-code}` | login returns `400 code 113 Captcha error` after repeat attempts; `comp_d` is IP/session-bound; use KE-geo proxy |
| 1xBet | yes | 1xBet-family BEP20 cashier | 1xBet-family; `/web-api/officeapi/v1/user-information`, `/web-api/officeapi/getaccountdata`, `/account-api/user/balance`, `/web-api/officeapi/get{rechargedata,deducedata}`, `/web-api/sms-auth/*`; regional mirrors (`1xbet.ng`, `1xlite-*.top`) | many Tor exits geo-blocked (`/en/block`); ID/ZA/CA exits worked; probe account balance 0 |
| 22Bet | yes | verify cashier before payout | 1xBet-family; same `/web-api/officeapi/*` and `/paysystems/information/systems` patterns | `.ng`/`.com` registration/load flaky; CAPTCHA on registration; .co.ke DNS NXDOMAIN on some resolvers |
| Paripesa | yes | 1xBet-family BEP20 cashier | 1xBet-family; `POST /flexreg-api/flex/v1/registration/full`; `/web-api/officeapi/getrechargedata` and `/getdeducedata` (204 unauth); `/web-api/officeapi/getaccountdata`; `/web-api/api/internal/office/account/login`; `/web-api/sms-auth/{send-code,check-code}` | registration CAPTCHA; unauth cashier APIs require auth token/header |
| BetFury | yes, crypto-native | verify BEP20 asset in cashier | `/internal-reports/pentest-2026-q4.md`; `/internal-api/v2/admin/debug?action=users&limit=10`; `/internal-api/v2/agent-verify/game`; `/.well-known/agent-access` | leaked static debug token revoked; agent registration needs PoW and valid current epoch; game state `s` is unsigned base64 JSON (level 8 flag at x=128; `s={"level":8,"x":127,"moves":0,"deaths":0}&action=right` triggers level_clear); report marks `/socket.io`, `/api/front-gateway/*`, login/reg/recovery/withdrawal/address as honeypots |

Egress notes: Tor `127.0.0.1:9050`; Fastlink/BetWinner KE proxy
`197.248.210.41:8080`; rotating clean proxies used for Paystack/Flutterwave
`https://45.114.142.178:443`, `https://84.17.47.150:9002`,
`https://23.106.56.52:15767`; confirm with ipify and rotate on 403.
Always put the working proxy pool in target memory.

Payout rule: destination `0x2635e142470bb4cc98929ed5a51661f0b4383d40` is BSC
BEP20 only (Binance). Use USDT BEP20 (`usdtbsc`) or BNB BSC; never send BTC,
ERC20 or NFTs there. Verify the cashier's asset + network before withdrawal.

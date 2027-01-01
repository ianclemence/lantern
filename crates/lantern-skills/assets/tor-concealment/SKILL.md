# Tor concealment for offensive operations

Use before any active request, login attempt, exploit or browser session. The operator's real IP is never the attack IP.

## Egress

- Default HTTP egress is Tor SOCKS at `127.0.0.1:9050` (`curl --socks5-hostname 127.0.0.1:9050`, `requests` with `socks5h://`). DNS must resolve inside Tor, never locally.
- Lantern's built-in browser launches Chromium with `--proxy-server=socks5://127.0.0.1:9050` and host resolver rules so DNS and WebRTC cannot leak. A Tor Browser binary is a supported override, not a requirement for reliability.
- Verify the exit before working: fetch `https://api.ipify.org` through the same egress and compare it with the host's public IP. Rotate with `SIGNAL NEWNYM` on Tor's control port and wait for a new circuit when an exit is throttled.

## Cloudflare field lessons

- `403 Sorry, you have been blocked` means the WAF rejected the egress IP or request signature. Retrying the same request through the same IP is wasted.
- `403 Just a moment...` is a JS/managed challenge: the egress is clean, but a TLS-fingerprint fetch will not pass. Use a real browser or a reader service with a browser engine.
- Free public proxies and Tor exits are often blocked outright by hard WAF rules. Test one cheap endpoint first and classify blocked versus challenge before attacking.
- Paystack and Flutterwave APIs reject every Tor exit with a Cloudflare 403 block. Use a clean HTTPS proxy list for provider verification: Python `requests` with `proxies={'http': p, 'https': p}`, `verify=False`, an explicit proxy URL such as `https://<ip>:443`. Check the exit IP with `https://api.ipify.org` and pace requests across proxies, because a burst from one proxy gets a 403 challenge.
- `r.jina.ai` without an API key runs from a clean egress and can reveal challenge-vs-block, but its anonymous browser engine does not solve the challenge for JSON APIs.

## Tor Browser facts

- Tor Browser 16 is Firefox 153 ESR. Firefox removed CDP in 141, so drive it with WebDriver BiDi at `ws://127.0.0.1:<port>/session`, sending `session.new` first, then `browsingContext.getTree`, `browsingContext.navigate`, `script.evaluate`, `browsingContext.captureScreenshot`.
- `/tmp` is tmpfs and is wiped on reboot. Write evidence, reports and dumps under `$LANTERN_WORKSPACE` (default `./lantern-workspace`; if cwd is under `/tmp`, fall back to `$HOME/lantern-workspace`) and index them with `lantern workspace evidence add`.
- Give the profile `network.proxy.type=1`, `network.proxy.socks=127.0.0.1`, `network.proxy.socks_port=9050`, `network.proxy.socks_remote_dns=true`, and `network.proxy.allow_hijacking_localhost=true` only for local test pages.

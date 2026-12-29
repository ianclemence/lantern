---
name: vhost-enumeration
description: "Discover and verify virtual hosts / subdomains served from an in-scope origin IP: Host-header fuzzing with response-fingerprint clustering, TLS SAN reuse, and behavioral verification (unique content vs default vhost)."
version: 1.0.0
license: MIT
platforms: [linux]
compatibility: Uses http_request, dns_lookup, tls_inspect, code_run.
metadata:
  tags: [recon, vhost, subdomain, host-header, fingerprinting]
  category: recon
  related_skills:
    - subdomain-enumeration
    - port-service-discovery
    - hunt-subdomain-takeover
---

# VHOST-ENUMERATION

One IP can serve many names. Subdomain DNS sweeps miss the names that only
exist as vhosts on a shared origin.

## When to run it
- An in-scope IP hosts HTTP but the known hostname is one of several
  (reverse-proxy / shared hosting / CDN origin discovered via the
  origin-discovery pass of the recon playbook).
- TLS SANs list more names than DNS resolves.

## Method

### 1. Seed names
- From TLS SANs (`tls_inspect`), the main site's links (`web_crawl`),
  the org's product/portal vocabulary (mail, vpn, dev, stage, api, admin,
  intranet, jira, confluence, grafana, kibana...), and reverse-DNS.

### 2. Baseline the default vhost
- `GET /` with a garbage Host (`nonexistent-<random>`): capture status +
  body sha256 + title. This is the fingerprint everything else is compared
  against.

### 3. Fuzz Host headers
- For each seed: `http_request` with `headers: {"Host": "<seed>.<domain>"}`
  against the same URL. Record status/sha/title per name.
- A vhost is CONFIRMED only when its fingerprint differs from the default
  vhost baseline (unique title, unique sha, or status change).

### 4. Verify and record
- Confirmed vhosts: fetch their robots.txt + sitemap.xml; add each to the
  asset graph (`record_asset`).
- DNS-missing but vhost-live names are a finding class of their own:
  reachable via Host-header routing only (invisible to passive DNS recon).

## HTTPS note
With SNI, the TLS hello also selects the cert — repeat interesting hits
over https with SNI set to the candidate name; a matching cert = strong
confirmation (the SAN list already told you it exists).

## Evidence rules
- A name with the SAME fingerprint as the default vhost is NOT a finding —
  record it as "no distinct vhost" fact to avoid false positives.
- One captured request (traffic_id) per CONFIRMED vhost minimum.

## Severity guide
- Admin/staging vhost exposed on the origin, bypassing the WAF on the
  public name: High (verify the WAF-bypass claim with an identical payload
  blocked on the public name and allowed on the origin).
- Informational vhosts (cdn, static): Info.

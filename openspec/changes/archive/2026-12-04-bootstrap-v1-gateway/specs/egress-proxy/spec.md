# Egress Proxy Specification

## Purpose

Provides a minimal audited HTTP `CONNECT` proxy attached to `egress-slot-k` and `egress-wan` that restricts outbound transport traffic exclusively to normalized WhatsApp domains on port 443 with global-unicast-only IP pinning, strict parser hardening, resource caps, and domain-only logging.

## ADDED Requirements

### Requirement: Strict HTTP CONNECT parsing and hostname normalization
The proxy MUST reject non-`CONNECT` methods with HTTP `405`, cap request headers at 8 KiB with bounded early-data buffering, ignore the `Host` header, reject duplicate/pipelined requests, `xn--`/IDN punycode, userinfo (`@`), percent-encoding, whitespace, and absolute-form URIs with HTTP `403`, and lowercase plus strip at most one trailing dot before allowlist matching.

#### Scenario: Non-CONNECT method returns HTTP 405
- **WHEN** a client sends `GET https://web.whatsapp.com/` or `POST /` to the proxy
- **THEN** the proxy responds with HTTP `405` and closes the connection

#### Scenario: Malformed, punycode, or absolute-form CONNECT target returns HTTP 403
- **WHEN** a client issues `CONNECT xn--whatsapp.com:443`, `CONNECT user@web.whatsapp.com:443`, `CONNECT web.whatsapp.com%2f:443`, `CONNECT https://web.whatsapp.com:443`, or headers exceeding 8 KiB
- **THEN** the proxy responds with HTTP `403` without resolving DNS or dialing

#### Scenario: Mixed-case hostname with single trailing dot normalizes cleanly
- **WHEN** a client issues `CONNECT WEB.WHATSAPP.COM.:443` with a spoofed `Host: evil.example` header
- **THEN** the proxy ignores `Host`, normalizes the target to `web.whatsapp.com`, and proceeds to IP validation

### Requirement: Apex and suffix WhatsApp allowlist on port 443 and IP-literal rejection
After normalization, the proxy MUST allow exclusively exact apex domains `whatsapp.com` and `whatsapp.net` and their subdomains (`.whatsapp.com`, `.whatsapp.net`) on TCP port `443`, rejecting all IPv4/IPv6 literals, non-443 ports, and non-matching hostnames with HTTP `403`.

#### Scenario: IP-literal or non-443 CONNECT returns HTTP 403
- **WHEN** a client issues `CONNECT 157.240.1.54:443`, `CONNECT [2a03:2880:f11c:8083::]:443`, `CONNECT web.whatsapp.com:80`, or `CONNECT evil-whatsapp.com:443`
- **THEN** the proxy responds with HTTP `403` and makes zero outbound connections

### Requirement: Global-unicast-only A and AAAA resolve-check-pin-dial
The proxy MUST resolve both `A` and `AAAA` records, accept ONLY verified global unicast IP addresses—rejecting RFC1918, loopback, link-local/metadata, CGNAT, ULA, unspecified, IPv4-mapped IPv6, `64:ff9b::/96`, `2002::/16`, `2001::/32` (Teredo), `::/96`, multicast (`224.0.0.0/4`, `ff00::/8`), `240.0.0.0/4`, `198.18.0.0/15`, `192.0.0.0/24`, documentation ranges, and broadcast—with HTTP `403`, and dial/fallback ONLY across verified pinned IPs.

#### Scenario: Non-global-unicast DNS answer is rejected with HTTP 403
- **WHEN** an allowed hostname resolves to `127.0.0.1`, `169.254.169.254`, `10.0.0.5`, `198.18.0.1`, `224.0.0.1`, `fc00::1`, `64:ff9b::1`, `2001::1`, `2002::1`, or `::ffff:127.0.0.1`
- **THEN** the proxy responds with HTTP `403` and refuses to dial that IP

#### Scenario: Dial and fallback use only verified pinned global-unicast IPs
- **WHEN** an allowed hostname resolves to two verified global-unicast IPs and the first refuses connection
- **THEN** the proxy dials the exact pinned first IP, falls back only to the pinned second verified IP without a second DNS lookup, and establishes the tunnel

### Requirement: Concurrent tunnel cap, idle timeout, and byte limits
The proxy MUST enforce configurable caps on maximum concurrent tunnels (returning HTTP `503` when exceeded), per-tunnel idle timeout, and per-tunnel maximum bytes transferred.

#### Scenario: Exceeding concurrent tunnel cap returns HTTP 503
- **WHEN** active tunnels reach the configured maximum concurrency limit and a new `CONNECT` arrives
- **THEN** the proxy responds with HTTP `503` without disrupting existing active tunnels

#### Scenario: Idle or byte-capped tunnel terminates cleanly
- **WHEN** an established tunnel exceeds the idle timeout or per-tunnel byte cap
- **THEN** the proxy closes both sides of the tunnel and logs the termination reason

### Requirement: Domain-only structured audit logging with optional slot attribution
The proxy MUST emit structured JSON logs recording timestamp, source slot (from network address or optional per-slot `Proxy-Authorization` identity without logging credentials), normalized domain, port, decision (`allow`/`deny`), HTTP status, pinned IP, bytes transferred, and duration, and MUST NEVER log TLS payload bytes or secret headers.

#### Scenario: Audit log records slot attribution and domain with zero payload
- **WHEN** a tunnel from `slot-1` is allowed or denied
- **THEN** a structured JSON log entry records slot identity, domain, port, status, and metrics with zero TLS payload or credential strings

# NanoPROXY

A lightweight, self-contained **DNS + Explicit HTTP/HTTPS Proxy + Transparent SNI/HTTP Proxy** payload for jailbroken PS5/PS4 (based on [drakmor/nanoDNS](https://github.com/drakmor/nanoDNS)).

## Features

- **Local DNS Server (`127.0.0.1:53`)**:
  - Blocks Sony firmware update & telemetry domains (`[overrides]`) with strict **`[exceptions]` > `[overrides]`** priority.
  - Resolves unpoisoned DNS over TCP through your upstream HTTP proxy (`CONNECT 1.1.1.1:53` / `8.8.8.8:53`) with an in-memory DNS cache, automatic proxy cooldown, and direct UDP fallback.
  - Automatic cleanup of conflicting background `nanodns.elf` / older `nanoproxy.elf` processes on startup.
- **Explicit HTTP/HTTPS Proxy (`127.0.0.1:8877`)**:
  - Forwards system & WebKit HTTP/HTTPS requests to your LAN upstream proxy (e.g. Clash / Mihomo).
  - Enforces `[exceptions]` > `[overrides]` (returns `403 Forbidden` for blocked domains, or routes non-zero override IPs directly) and `[bypass]` / `bypass_lan` for direct local LAN connections.
- **Transparent TLS SNI (`127.0.0.1:443`) & HTTP (`127.0.0.1:80`) Proxy**:
  - Captures PS5 Homebrew apps and direct-socket clients that ignore the PS5 system HTTP proxy setting.
  - Extracts TLS SNI / HTTP `Host` headers without decrypting or installing custom certificates, honoring `[exceptions]`, `[overrides]`, `[bypass]`, and `bypass_lan`.
- **Backward Compatible with `nanoDNS`**:
  - Automatically falls back to `/data/nanoproxy/nanodns.ini` or `/data/nanodns/nanodns.ini` if `/data/nanoproxy/nanoproxy.ini` is absent.
  - Preserves built-in PlayStation `[overrides]` and `[exceptions]` when omitted from legacy configs.
  - Runs in pure `nanoDNS` mode (no proxy/SNI listeners) when `[proxy]` has no `server` or `proxy_enabled=0`.
- **Minimal, Clean Logging**:
  - `debug=0` (default): logs only startup/version banner, active listeners, warnings, and errors to keep `/data/nanoproxy/nanoproxy.log` tiny.
  - `debug=1`: logs concise 1-line summaries per DNS/Proxy/SNI request.

## PS5 Setup

1. Copy [`nanoproxy.ini.example`](nanoproxy.ini.example) to `/data/nanoproxy/nanoproxy.ini` on your PS5 and set your upstream proxy under `[proxy]`:
   ```ini
   [proxy]
   server=192.168.1.64:7897
   timeout_ms=10000
   dns_via_proxy=1
   bypass_lan=1
   transparent_sni=1
   ```
2. On PS5 **Settings → Network → Set Up Internet Connection**:
   - **Primary DNS**: `127.0.0.1`
   - **Proxy Server**: `127.0.0.1`, Port `8877`
3. Inject `nanoproxy.elf` (via `elfldr` / `websrv` / etaHEN).

## Build from Source

```bash
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
make clean && make all    # builds nanoproxy.elf (PS5)
make host                 # builds nanoproxy-host (macOS/Linux local testing)
make -f Makefile.ps4      # builds nanoproxy-ps4.elf (requires PS4_PAYLOAD_SDK)
```

## Credits

- Based on [drakmor/nanoDNS](https://github.com/drakmor/nanoDNS).
- Built with [ps5-payload-dev/sdk](https://github.com/ps5-payload-dev/sdk).

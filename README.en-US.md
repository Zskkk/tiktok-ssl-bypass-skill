# tiktok-ssl-bypass-skill

> Bypass **Cronet / BoringSSL** certificate verification for [Claude Code](https://docs.claude.com/en/docs/claude-code) skills, combined with **Frida + IDA MCP** to quickly generate SSL Pinning bypass scripts for TikTok / Douyin and other ByteDance Apps.

English: [README_EN.md](README_EN.md)

---

## ⚠️ Disclaimer

This project is for **authorized security testing, protocol analysis, and learning research** only (your own device, your own traffic, CTF, compliant penetration testing). Users must comply with local laws and regulations; commercial or illegal use is strictly prohibited. All consequences arising from the use of this project are borne solely by the user and are unrelated to the author.

---

**Core Principle:** The third parameter `callback` of `SSL_CTX_set_custom_verify(ctx, mode, callback)` is a custom verification callback defined by the application, with return value enum `0=ok / 1=invalid / 2=retry`. Using `Interceptor.attach` to **only change the failure `1` to `0`** in the callback's `onLeave` (allowing the async signal `2` without replacing the entire callback) bypasses the verification without breaking the Cronet state machine.

```
Java API → JNI → Cronet C API → Chromium net stack → BoringSSL(SSL_CTX_set_custom_verify)
```

For detailed reverse engineering ideas, see the skill document: [`skills/rev-cronet-ssl/SKILL.md`](skills/rev-cronet-ssl/SKILL.md)

---

## Repository Contents

| File | Description |
|------|-------------|
| `skills/rev-cronet-ssl/SKILL.md` | Main skill file: activation triggers, detection principles, **IDA MCP reverse engineering workflow**, bypass strategy decision tree |
| `skills/rev-cronet-ssl/assets/tiktok_ssl_bypass.js` | **Bypass script**: tested and working on TikTok `45.7.1`, also applicable to Douyin and other Cronet Apps. Locates symbols in the App's own BoringSSL (excluding system `libssl.so`), polls + dlopen dual detection, skips QUIC callbacks, deduplicates by address, only `1→0`; includes offset fallback and backtrace debug switch |

---

## Quick Start

### Prerequisites

- A rooted Android device / emulator with your proxy CA trusted by the system
- `frida-server` (or gadget) running on the device, `frida` tool on PC
- Proxy tool (mitmproxy / Charles / BurpSuite)

### Running (Using TikTok as Example)

```bash
# Spawn mode (use -U for local USB; use -H host:port for network forwarding to frida-server)
# Must use spawn (-f): SSL_CTX is created early at launch; attaching too late means the hook won't catch it
frida -U -f com.zhiliaoapp.musically \
      -l skills/rev-cronet-ssl/assets/tiktok_ssl_bypass.js

# Douyin (same script)
frida -U -f com.ss.android.ugc.aweme \
      -l skills/rev-cronet-ssl/assets/tiktok_ssl_bypass.js
```

After running the script, the hook takes effect:

![Running Frida Script](./docs/run-frida.png)

### Result

Charles successfully captures App traffic:

![Capture Result](./docs/capture-result.png)

---

## Using as a Claude Code Skill

Combined with [IDA Pro MCP](https://github.com/mrexodia/ida-pro-mcp), enabling Claude to automatically complete the full workflow of "loading so → locating `SSL_CTX_set_custom_verify` → confirming verification callback → calculating offset → generating version-specific script".

Installation (symlink the skill to your project's `.claude/skills/`):

```bash
git clone https://github.com/Zskkk/tiktok-ssl-bypass-skill.git
ln -s "$(pwd)/tiktok-ssl-bypass-skill/skills/rev-cronet-ssl" \
      /path/to/your-project/.claude/skills/rev-cronet-ssl
```

Then in Claude Code, ask it to "use rev-cronet-ssl with IDA MCP to generate a Frida script for bypassing TikTok SSL and save it in the current directory".

![Claude Generates Script](./docs/claude-generate.png)

---

## Applicable Scope

| App | Package Name | Main Module |
|-----|--------------|-------------|
| TikTok | `com.zhiliaoapp.musically` | `libsscronet.so` |
| Douyin | `com.ss.android.ugc.aweme` | `libsscronet.so` |

TikTok and Douyin share the same protocol stack, so the ideas are interchangeable (only the offset varies by version). TikTok region restriction: remove SIM card + change device language/timezone to overseas + route IP through overseas.

---

## License

[MIT](LICENSE)

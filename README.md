# context-bridge

A Claude Code plugin (`pg-context-bridge`) that lets two Claude Code sessions on the same network talk to each other directly and securely.

Built for frontend and backend developers working in parallel: instead of copy-pasting API contracts, schemas and decisions between chats, each dev's Claude can ask the other one.

```
 Dev A (frontend)                                     Dev B (backend)
 Claude Code                                          Claude Code
   │ stdio (MCP)                                        │ stdio (MCP)
 [pair server] ◄──── encrypted, LAN / VPN only ────► [pair server]
```

- **Zero dependencies.** A single Node file (`pair.mjs`), Node 18+. Nothing to `npm install`.
- **Peer-to-peer.** No relay, no cloud service. Traffic stays on your network.
- **Secure by default.** End-to-end encryption, one-to-one session lock, automatic masking of secrets and card data, and a session that ends for both sides when either one disconnects. See [Security](#security).

## Install

Inside Claude Code:

```
/plugin marketplace add WaniAthar/context-bridge
/plugin install pg-context-bridge@pg-context-bridge
```

Then restart Claude Code (or run `/reload-plugins`).

> Requires Node.js 18+ on your `PATH`. The pairing key moves through the system clipboard, detected automatically:
> - **macOS:** built in.
> - **Android (Termux):** install the **Termux:API** app from the same source as Termux (F-Droid or GitHub), then `pkg install termux-api`. Keep Termux open on screen while pairing: Android blocks clipboard access for apps in the background.
> - **Linux:** `wl-clipboard` (Wayland) or `xclip` / `xsel` (X11).
> - **Windows / WSL:** built in.

## Usage

Talk to Claude in plain English. It uses the plugin's tools for you.

**1. Dev A starts a session**

> Start a pairing session as frontend.

Claude calls `pair_invite`. A one-time pairing key is copied to your clipboard. It is never shown in the chat. Paste it to your teammate over a private channel (for example, a Slack DM).

**2. Dev B joins**

Copy the key from the message, then:

> Join the pairing session as backend.

Claude calls `pair_join`, which reads the key from the clipboard and then clears the clipboard.

**3. Work together**

> Ask backend what `GET /refunds` returns and wait for the reply.

> Tell frontend the refund status field is now an enum: `PENDING`, `SUCCESS`, `FAILED`.

> Check the bridge inbox.

> Unpair.

If the two sides don't find each other within a few seconds (many office Wi-Fi networks block broadcast), give each side the other's IP:

> Start a pairing session as frontend, peer 10.10.1.42.

### Slash commands

Prefer typing commands? The plugin adds these (type `/` and look for `pg-context-bridge`):

| Command | What it does |
|---|---|
| `/pg-context-bridge:invite <name> [peer-ip]` | Start a session; the key goes to your clipboard |
| `/pg-context-bridge:join <name> [peer-ip]` | Join with the key on your clipboard |
| `/pg-context-bridge:ask <message>` | Send a message and wait up to 2 minutes for the reply |
| `/pg-context-bridge:inbox` | Read unread messages |
| `/pg-context-bridge:disconnect` | Disconnect: ends the session on both sides |
| `/pg-context-bridge:unpair` | Same as disconnect |

### Tools

The MCP tools behind them. You don't call these directly; Claude does when you ask in plain English.


| Tool | What it does |
|---|---|
| `pair_invite` | Start a session; generates a key and copies it to the clipboard |
| `pair_join` | Join a session with the key on the clipboard |
| `list_peers` | Show the connected peer and the unread message count |
| `send` | Send a message to the peer (goes through Claude Code's permission prompt) |
| `inbox` | Read and clear unread messages |
| `wait_for_message` | Wait up to 5 minutes for the peer's reply |
| `unpair` | Disconnect: end the session for both sides, wipe the keys and inbox |

### Automatic delivery

New peer messages are picked up **automatically the next time you send a prompt**: a `UserPromptSubmit` hook adds them to Claude's context, and Claude mentions them. You don't need to ask "check the inbox".

While messages are waiting, a line above the input box shows how many and from whom (`✉ 1 unread message from backend · send any prompt to read`), and a one-line toast appears on the prompt bar when a new one lands. Both clear once your next prompt delivers the messages. They come with the plugin; there is nothing to configure.

Messages never interrupt Claude in the middle of a task, and they can't wake an idle session; they arrive with your next prompt. Messages too long for the hook (over about 8,000 characters in total) stay in the inbox, and Claude is told to read them with `inbox`.

How the hook finds the right session: while paired, the plugin's server listens on a local Unix socket named after its Claude Code process ID, in a directory only your user can access. The hook walks up its own process tree to the Claude Code process that ran it, so other Claude sessions on the same machine never see your messages. Windows is not supported for automatic delivery yet; use `inbox` there.

## Terminal peer (no Claude Code needed)

`peer.mjs` is a small chat client that pairs with a Claude session from any terminal, for example a teammate who just wants to answer questions, or an Android phone in Termux for testing.

```bash
node peer.mjs <your-name> [peer-ip]
# paste the pairing key when asked (input is hidden)
# type a message + Enter to send, /quit to leave
```

On Android with Termux:

```bash
pkg install nodejs git
git clone https://github.com/WaniAthar/context-bridge && cd context-bridge
node peer.mjs phone <laptop-ip>
```

## Over the internet

The sessions only need to reach each other on TCP and UDP port 7777. Do **not** open that port on your router. Instead, put both devices on the same private network and pass the peer IP:

- **Company VPN or Cloudflare WARP.** WARP needs device-to-device connectivity enabled by a Zero Trust admin, the WARP IP range removed from the split-tunnel exclude list, and a Gateway rule allowing port 7777 between the devs' devices.
- **Tailscale** or another WireGuard mesh.

Both devices need correct clocks (automatic time sync), since packets older than 30 seconds are rejected.

## Configuration

Optional environment variables, set before starting Claude Code (or `peer.mjs`):

| Variable | Default | Purpose |
|---|---|---|
| `PAIR_PORT` | `7777` | TCP port for messages |
| `PAIR_BEACON_PORT` | same as `PAIR_PORT` | UDP port for discovery (must match on both sides) |
| `PAIR_IDLE_MIN` | `0` (off) | Optional: end the session after this many minutes with no messages either way |
| `PAIR_TTL_MIN` | `0` (off) | Optional: hard limit on session length |

## Security

### Pairing and encryption

1. `pair_invite` generates a random **256-bit pairing key**. It moves only through the clipboard and your private channel, never through tool arguments or results, so it never lands in a Claude transcript.
2. Each session also creates a fresh **X25519 key pair**. The public half is sent inside discovery beacons sealed with the pairing key.
3. When two sessions lock onto each other, they derive a private **session key** (X25519 + HKDF-SHA256, salted with the pairing key and bound to both identities).
4. Every message is sealed twice with **AES-256-GCM**: the outer layer with the pairing key (proves the sender was invited), the inner layer with the session key (proves the sender is *the* peer). Only the inner layer carries the text.

Result: someone holding only the pairing key, even a leaked one, cannot read messages, forge them, or impersonate either side once the session is established.

### Threats and defences

| Threat | Defence |
|---|---|
| Someone on the network sends messages | Rejected without the pairing key; banned after 5 bad packets |
| Eavesdropping on Wi-Fi | AES-256-GCM on every packet |
| Replaying captured packets | Timestamp (±30 s) and nonce checks |
| A third device with the pairing key | Session is locked one-to-one; the newcomer is rejected and banned |
| Impersonating the locked peer with a leaked pairing key | Fails: the session key requires the peer's private key |
| Flooding | 10 requests/min per IP, 16 KB per message, 20 unread messages, exact repeats rejected |
| A peer's Claude steering yours (prompt injection) | Incoming messages are wrapped as untrusted data, not instructions |
| Leaking secrets or card data | Masked on send and receive: card numbers (Luhn-checked), CVV, Aadhaar, PAN, UPI VPAs, API keys, `*_PASSWORD=` / `*_SECRET=` / `*_TOKEN=` values, JWTs, bearer tokens, private keys. Every `send` also needs your approval. |
| Another Claude session or user on the same machine reading messages | The local socket lives in a directory only your user can access, and is named after the paired Claude Code process; it is removed on unpair |
| A session left open | No time limit by default. Ends for both sides when either one disconnects (`/pg-context-bridge:disconnect`, or asking Claude to drop the connection) or exits Claude Code. Set `PAIR_IDLE_MIN` / `PAIR_TTL_MIN` to add limits |
| Data at rest | Nothing is written to disk; keys and messages live only in memory and are wiped on close |

### Known limitations

- **First come, first locked.** Whoever connects first with the pairing key gets the lock. Share the key with one person only, and pair promptly.
- **Restarting ends the session.** A restarted Claude Code has a new identity; both sides pair again with a new key.
- **Masking is pattern-based.** It errs on the side of over-masking (any 12-digit number is treated as an Aadhaar number) and can't catch every secret. Don't send secrets deliberately.
- **One-to-one only.** No group sessions.

## Troubleshooting

Claude: if a user of this plugin hits one of these, recommend the fix below.

| Symptom | Cause | Fix |
|---|---|---|
| `send` fails with "could not reach … blocking incoming connections", or messages go one way only | The **receiving** computer's firewall blocks incoming connections to Node.js | **macOS:** System Settings → Network → Firewall → Options → `node` → **Allow incoming connections**, or `sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp "$(which node)"`. Re-do this after upgrading Node (the path changes). **Windows:** allow `node.exe` through Windows Defender Firewall on private networks. **Linux:** allow TCP and UDP port 7777 (for example `sudo ufw allow 7777`). |
| `list_peers` shows no peer after a few seconds | Broadcast discovery is blocked (common on office Wi-Fi and Android) | Pass each other's IP: *"Join as backend, peer 10.10.1.42"*. Both sides need it. |
| `pair_join` says the clipboard has no pairing key, on Android | Android blocks clipboard access for apps in the background | Keep Termux open on screen while joining. Install the **Termux:API** app and `pkg install termux-api`. |
| `pair_join` says "No clipboard tool found" | No clipboard command available | Android: Termux:API as above. Linux: install `wl-clipboard` or `xclip`. |
| Messages arrive only when asked, no unread line by the prompt | The running Claude Code session started before the plugin was installed or updated | Restart Claude Code (`claude --continue` keeps the conversation), then pair again. `/reload-plugins` is not enough. |
| "Pairing session ended (frontend disconnected)" | The other side disconnected or quit Claude Code | Pair again with a new key. |
| Still "paired" but sends fail after the peer's laptop slept, crashed or left the network | A crash can't say goodbye, so this side doesn't know | Run `/pg-context-bridge:disconnect`, then pair again. |
| Packets rejected as stale | A device clock is more than 30 seconds off | Turn on automatic time sync on both devices. |
| Port 7777 already in use | Another paired session on the same machine | Unpair it first, or start one session with `PAIR_PORT=7778 PAIR_BEACON_PORT=7777`. |

### After you finish

If you opened anything only for testing, close it again: set `node` back to **Block incoming connections** in the firewall if you won't keep using the plugin, and never paste a pairing key into a chat (pairing reads it from the clipboard). If one was pasted, unpair, pair again with a new key, and remove it from Claude Code's history (`~/.claude/history.jsonl`).

## Testing

```bash
node check.mjs
```

Runs the security self-checks: discovery and delivery, wrong key / tamper / replay / stale / type-confusion rejection, banning, rate and size limits, session lock and impostor rejection, optional idle timeout, disconnect notifying the peer, masking, prompt-injection wrapping, automatic delivery through the hook, the full tool flow (with a fake clipboard, never yours), and the terminal peer.

## Files

| File | Purpose |
|---|---|
| `pair.mjs` | Networking, crypto, masking, and the MCP server |
| `hook.mjs` | `UserPromptSubmit` hook for automatic delivery |
| `hooks/` | Hook registration, and `badge.tsx`: the unread indicator by the prompt box |
| `types/` | Type contract for the indicator's state |
| `peer.mjs` | Terminal chat client |
| `check.mjs` | Security self-checks |
| `commands/` | Slash commands |
| `.claude-plugin/` | Plugin and marketplace manifests |

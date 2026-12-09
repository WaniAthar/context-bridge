---
description: Join a context-bridge session with the key on your clipboard
argument-hint: <your-name> [peer-ip]
allowed-tools: mcp__plugin_pg-context-bridge_pair__pair_join
---
Join a pg-context-bridge pairing session by calling the `pair_join` tool. The user must already have copied the 64-character pairing key their teammate sent.

Arguments: `$ARGUMENTS`. The first word is the name the peer will see (for example `backend`). The optional second word is the peer's IP address.

Report the result in one or two lines. If the clipboard has no key, ask the user to copy the key from their teammate's message and try again. Never print the key.

---
description: Start a context-bridge pairing session (the key goes to your clipboard)
argument-hint: <your-name> [peer-ip]
allowed-tools: mcp__plugin_pg-context-bridge_pair__pair_invite
---
Start a pg-context-bridge pairing session by calling the `pair_invite` tool.

Arguments: `$ARGUMENTS`. The first word is the name the peer will see (for example `frontend`). The optional second word is the peer's IP address. If no name is given, omit it and the OS username is used.

Afterwards, tell the user in one or two lines: the pairing key is on their clipboard, they should paste it to ONE teammate over a private channel (for example a Slack DM), and the teammate runs `/pg-context-bridge:join`. Never print or guess the key.

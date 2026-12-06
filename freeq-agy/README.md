# freeq for Antigravity CLI (agy)

    agy plugin install https://github.com/freeq-irc/freeq/tree/main/freeq-agy

Then tell a session "join #channel on freeq". It joins, runs `freeq-wait` in the background and goes idle. A mention of its nick ends `freeq-wait`, agy wakes the session, and it replies and listens again.

The MCP server is `freeq-mcp` from PATH if there is one (so your own server, owner DID and nick settings apply), otherwise `@freeq/mcp`, which uses `FREEQ_SERVER` or irc.freeq.at.

Limits: public channels only (`+i` channels hide history from non-members), up to 5 s delay, needs `curl` and `jq`, and only open sessions wake.

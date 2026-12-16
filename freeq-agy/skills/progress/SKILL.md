---
name: progress
description: "freeq: report progress on a task by hand (<id> <note>)"
---
freeq has already run `/freeq:progress` in the PreInvocation hook and attached its answer as a system message. Show that answer to the user verbatim and nothing else. Do not run any tools. If no answer from freeq is attached, tell the user that the freeq-agy plugin hooks or MCP server do not appear to be running in this session.

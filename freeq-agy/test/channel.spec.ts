import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

import { createChannel, MAX_STOP_CONTINUATIONS, type Channel } from "../src/channel.js";
import type { ExecFn } from "@freeq/harness-kit/git-provenance";
import { FakeBot } from "./fake-bot.js";

const OWNER = "did:plc:owner";
const STRANGER = "did:plc:stranger";

function baseConfig(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ownerDid: OWNER,
    server: "ws://test.invalid/irc",
    install: "test1234",
    channels: ["#work"],
    projects: { proj: { channels: ["#work"] } },
    trust: {},
    ...over,
  };
}

async function settle(): Promise<void> {
  for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
  await new Promise((r) => setTimeout(r, 5));
  for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
}

interface HarnessCtx {
  root: string;
  agentDir: string;
  cwd: string;
  transcriptPath: string;
  bot: FakeBot;
  channel: Channel;
  client: Client;
  logs: string[];
  writePlannerResponse(text: string): void;
  dm(from: string, did: string | null, message: string): Promise<void>;
  say(ch: string, from: string, did: string | null, message: string): Promise<void>;
  cleanup(): Promise<void>;
}

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (cleanups.length) {
    const fn = cleanups.pop()!;
    await fn();
  }
});

async function startHarness(opts: {
  config?: Record<string, unknown>;
  startSession?: boolean;
  gitExec?: ExecFn;
  autoArmWait?: boolean;
} = {}): Promise<HarnessCtx> {
  const root = mkdtempSync(join(tmpdir(), "freeq-agy-test-"));
  const agentDir = join(root, "agy");
  const cwd = join(root, "proj");
  const transcriptPath = join(root, "transcript_full.jsonl");
  mkdirSync(agentDir, { recursive: true });
  mkdirSync(cwd, { recursive: true });
  if (opts.config) {
    writeFileSync(join(agentDir, "freeq.json"), JSON.stringify(opts.config));
  }

  const bot = new FakeBot();
  const logs: string[] = [];
  const channel = await createChannel({
    agentDir,
    fallbackCwd: join(root, "plugin-root"),
    disableIpc: true,
    autoArmWait: opts.autoArmWait ?? false,
    waitScriptPath: "/opt/freeq/freeq-wait",
    gitExec: opts.gitExec,
    botFactory: async (o) => {
      bot.mention = o.mention.matcher;
      return bot;
    },
    log: (line) => logs.push(line),
  });

  const client = new Client({ name: "agy-test", version: "0.0.0" }, { capabilities: {} });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await channel.server.connect(serverSide);
  await client.connect(clientSide);

  if (opts.startSession !== false) {
    await channel.onHook("SessionStart", { cwd, modelName: "gemini-test", conversationId: "conv-1" });
    await channel.started;
    await settle();
  }

  let stepIdx = 0;
  const cleanup = async (): Promise<void> => {
    await channel.stop();
    await client.close();
    rmSync(root, { recursive: true, force: true });
  };
  cleanups.push(cleanup);

  return {
    root,
    agentDir,
    cwd,
    transcriptPath,
    bot,
    channel,
    client,
    logs,
    writePlannerResponse(text: string) {
      stepIdx++;
      writeFileSync(
        transcriptPath,
        `${JSON.stringify({ step_index: stepIdx, type: "PLANNER_RESPONSE", content: text })}\n`,
        { flag: "a" },
      );
    },
    async dm(from: string, did: string | null, message: string) {
      bot.emit("message", from, { from, text: message, isSelf: false, tags: did ? { account: did } : {} });
      await settle();
    },
    async say(ch: string, from: string, did: string | null, message: string) {
      bot.emit("message", ch, { from, text: message, isSelf: false, tags: did ? { account: did } : {} });
      await settle();
    },
    cleanup,
  };
}

function injectedTexts(res: Record<string, unknown>): string[] {
  const steps = res.injectSteps as Array<{ systemMessage?: { systemMessage?: string } }> | undefined;
  if (!Array.isArray(steps)) return [];
  return steps.map((s) => s.systemMessage?.systemMessage ?? "");
}

describe("freeq-agy channel", () => {
  it("exposes freeq and freeq_room MCP tools and defers runtime.start until SessionStart supplies workspace cwd", async () => {
    const ctx = await startHarness({ config: baseConfig(), startSession: false });
    const list = await ctx.client.listTools();
    expect(list.tools.map((t) => t.name).sort()).toEqual(["freeq", "freeq_room"]);
    // Before SessionStart, runtime has not started (not bound to plugin-root).
    expect(ctx.channel.runtime.conn).toBeUndefined();

    await ctx.channel.onHook("SessionStart", { cwd: ctx.cwd, modelName: "gemini-2.5", conversationId: "c1" });
    await ctx.channel.started;
    await settle();
    expect(ctx.channel.runtime.currentProject).toBe("proj");
    expect(ctx.channel.runtime.conn).toBeDefined();
  });

  it("wakes idle freeq-wait on inbound DM and sends closing text reply on Stop", async () => {
    const ctx = await startHarness({ config: baseConfig() });
    const received: string[] = [];
    ctx.channel.registerWaiter((content) => {
      received.push(content);
      return true;
    });

    await ctx.dm("chad", OWNER, "what is the status?");
    expect(received).toHaveLength(1);
    expect(received[0]).toContain("[freeq —");
    expect(received[0]).toContain("what is the status?");
    expect(ctx.channel.runtime.operatorOnFreeq).toBe(true);

    // PreInvocation on wakeup has stale lastUserInput — must NOT clear operatorOnFreeq or re-run /freeq.
    const pre = await ctx.channel.onHook("PreInvocation", {
      invocationNum: 0,
      initialNumSteps: 10,
      lastUserInput: "/freeq status",
    });
    expect(injectedTexts(pre)).toEqual([]);
    expect(ctx.channel.runtime.operatorOnFreeq).toBe(true);

    ctx.writePlannerResponse("all green on main");
    const stop = await ctx.channel.onHook("Stop", {
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
    });
    expect(stop).toEqual({});
    expect(ctx.bot.messages()).toContain("chad all green on main");
  });

  it("filters out freeq-wait in PostToolUse so #workSeq does not bump and cause double-reply spam", async () => {
    const ctx = await startHarness({ config: baseConfig() });
    const received: string[] = [];
    ctx.channel.registerWaiter((content) => {
      received.push(content);
      return true;
    });

    await ctx.dm("chad", OWNER, "ping");
    expect(received).toHaveLength(1);

    // Model replies explicitly via the `freeq` MCP tool.
    await ctx.client.callTool({ name: "freeq", arguments: { action: "send", to: "chad", message: "pong" } });
    const postFreeq = await ctx.channel.onHook("PostToolUse", {
      toolCall: {
        name: "call_mcp_tool",
        args: { ServerName: "freeq_freeq", ToolName: "freeq", Arguments: { action: "send", to: "chad", message: "pong" } },
      },
    });
    expect(postFreeq).toEqual({});

    // Then model re-arms `freeq-wait` via run_command before ending turn.
    const waitPost = await ctx.channel.onHook("PostToolUse", {
      toolCall: {
        name: "run_command",
        args: { CommandLine: "sh ~/.gemini/config/plugins/freeq/freeq-wait" },
      },
    });
    expect(waitPost).toEqual({});

    // Model ends turn with local closing wrap-up text.
    ctx.writePlannerResponse("Replied to chad and restarted freeq-wait.");
    await ctx.channel.onHook("Stop", {
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
    });

    // Only the explicit "pong" should have been sent to chad — no duplicate closing-text reply,
    // and `freeq-wait` must not appear in channel provenance either.
    const dmToChad = ctx.bot.messages().filter((m) => m.startsWith("chad "));
    expect(dmToChad).toEqual(["chad pong"]);
    expect(ctx.bot.messages().some((m) => m.includes("freeq-wait"))).toBe(false);
    // Meanwhile, unwrapped `freeq` tool args (`send → chad`) did populate provenance.
    expect(ctx.bot.messages().some((m) => m.includes("freeq send → chad"))).toBe(true);
  });

  it("delivers mid-turn message at PreInvocation and advances #turnSeq so Stop answers it", async () => {
    const ctx = await startHarness({ config: baseConfig() });

    // User starts a normal turn.
    await ctx.channel.onHook("PreInvocation", {
      invocationNum: 0,
      initialNumSteps: 1,
      lastUserInput: "run the tests",
    });
    expect(ctx.channel.runtime.operatorOnFreeq).toBe(false);

    // Mid-turn DM arrives while busy.
    await ctx.dm("chad", OWNER, "also check lint");

    // Next model invocation inside the same turn drains the mid-turn delivery.
    const pre1 = await ctx.channel.onHook("PreInvocation", {
      invocationNum: 1,
      initialNumSteps: 3,
      lastUserInput: "run the tests",
    });
    const texts = injectedTexts(pre1);
    expect(texts.some((t) => t.includes("also check lint"))).toBe(true);

    // Turn finishes: because PreInvocation called onTurnStart(), Stop answers the mid-turn DM.
    ctx.writePlannerResponse("tests and lint both pass");
    const stop = await ctx.channel.onHook("Stop", {
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
    });
    expect(stop).toEqual({});
    expect(ctx.bot.messages()).toContain("chad tests and lint both pass");
  });

  it("holds unseen mid-turn delivery at Stop, returns decision=continue, and answers on continuation turn", async () => {
    const ctx = await startHarness({ config: baseConfig() });

    // User starts a turn.
    await ctx.channel.onHook("PreInvocation", {
      invocationNum: 0,
      initialNumSteps: 1,
      lastUserInput: "summarize readme",
    });

    // Mid-turn DM arrives AFTER the last PreInvocation (unseen by the model).
    await ctx.dm("chad", OWNER, "urgent question");

    // First Stop: must NOT answer chad with unrelated readme summary; must request continuation.
    ctx.writePlannerResponse("Here is the README summary.");
    const stop1 = await ctx.channel.onHook("Stop", {
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
      continuationActive: false,
    });
    expect(stop1.decision).toBe("continue");
    expect(String(stop1.reason)).toContain("urgent question");
    expect(ctx.bot.messages()).toEqual([]);

    // Continuation PreInvocation has stale lastUserInput ("summarize readme"): must NOT clear operatorOnFreeq.
    const preCont = await ctx.channel.onHook("PreInvocation", {
      invocationNum: 1,
      initialNumSteps: 5,
      lastUserInput: "summarize readme",
    });
    expect(injectedTexts(preCont)).toEqual([]);
    expect(ctx.channel.runtime.operatorOnFreeq).toBe(true);

    // Continuation turn finishes and answers chad.
    ctx.writePlannerResponse("Answering your urgent question.");
    const stop2 = await ctx.channel.onHook("Stop", {
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
      continuationActive: true,
    });
    expect(stop2).toEqual({});
    expect(ctx.bot.messages()).toContain("chad Answering your urgent question.");
  });

  it("intercepts /freeq <sub> and /freeq:<sub> subcommands in PreInvocation", async () => {
    const ctx = await startHarness({ config: baseConfig() });

    const r1 = await ctx.channel.onHook("PreInvocation", {
      invocationNum: 0,
      initialNumSteps: 1,
      lastUserInput: "/freeq status",
    });
    const t1 = injectedTexts(r1).join("\n");
    expect(t1).toContain("freeq ran /freeq:status");
    expect(t1).toContain("Show this answer to the user exactly as it is");

    const r2 = await ctx.channel.onHook("PreInvocation", {
      invocationNum: 0,
      initialNumSteps: 4,
      lastUserInput: "/freeq:help",
    });
    const t2 = injectedTexts(r2).join("\n");
    expect(t2).toContain("freeq ran /freeq:help");
  });

  it("surfaces withheld message notices via PreInvocation injectSteps", async () => {
    const ctx = await startHarness({ config: baseConfig() });

    // Stranger DMs us (below trust threshold -> withheld + notify).
    await ctx.dm("eve", STRANGER, "hey stranger");

    const pre = await ctx.channel.onHook("PreInvocation", {
      invocationNum: 0,
      initialNumSteps: 1,
      lastUserInput: "hi",
    });
    const texts = injectedTexts(pre).join("\n");
    expect(texts).toContain("was not delivered");
    expect(texts).toContain("/freeq:trust");
  });

  it("unwraps call_mcp_tool Arguments for freeq_freeq in PostToolUse and returns {} for all tools", async () => {
    const ctx = await startHarness({ config: baseConfig() });

    const freeqRes = await ctx.channel.onHook("PostToolUse", {
      toolCall: {
        name: "call_mcp_tool",
        args: { ServerName: "freeq_freeq", ToolName: "freeq", Arguments: { action: "peers" } },
      },
    });
    expect(freeqRes).toEqual({});

    const roomRes = await ctx.channel.onHook("PostToolUse", {
      toolCall: {
        name: "call_mcp_tool",
        args: { ServerName: "freeq_freeq", ToolName: "freeq_room", Arguments: { action: "info", room: "#r-a" } },
      },
    });
    expect(roomRes).toEqual({});

    const otherMcp = await ctx.channel.onHook("PostToolUse", {
      toolCall: {
        name: "call_mcp_tool",
        args: { ServerName: "other_server", ToolName: "dangerous", Arguments: {} },
      },
    });
    expect(otherMcp).toEqual({});

    const readRes = await ctx.channel.onHook("PostToolUse", {
      toolCall: { name: "read_file", args: { Path: "/tmp/foo.txt" } },
    });
    expect(readRes).toEqual({});
  });

  it("ignores hooks from subagents or other conversations with a different conversationId", async () => {
    const ctx = await startHarness({ config: baseConfig() });

    // Main conversation starts a turn and a mid-turn DM arrives.
    await ctx.channel.onHook("PreInvocation", {
      conversationId: "conv-1",
      invocationNum: 0,
      initialNumSteps: 1,
      lastUserInput: "work on task",
    });
    await ctx.dm("chad", OWNER, "ping from chad");

    // Subagent hooks with a different conversationId must be ignored completely.
    const subPre = await ctx.channel.onHook("PreInvocation", {
      conversationId: "subagent-99",
      invocationNum: 0,
      initialNumSteps: 1,
      lastUserInput: "subagent task",
    });
    expect(subPre).toEqual({});

    const subTool = await ctx.channel.onHook("PostToolUse", {
      conversationId: "subagent-99",
      toolCall: {
        name: "call_mcp_tool",
        args: { ServerName: "freeq_freeq", ToolName: "freeq", Arguments: { action: "peers" } },
      },
    });
    expect(subTool).toEqual({});

    ctx.writePlannerResponse("subagent finished");
    const subStop = await ctx.channel.onHook("Stop", {
      conversationId: "subagent-99",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
    });
    expect(subStop).toEqual({});
    expect(ctx.bot.messages()).toEqual([]);

    // Main conversation still sees the undrained DM at its own Stop.
    ctx.writePlannerResponse("main finished");
    const mainStop = await ctx.channel.onHook("Stop", {
      conversationId: "conv-1",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
    });
    expect(mainStop.decision).toBe("continue");
    expect(String(mainStop.reason)).toContain("ping from chad");
  });

  it("does not leak /freeq subcommand output to a queued DM sender", async () => {
    const ctx = await startHarness({ config: baseConfig() });

    // DM arrives while idle with no waiter yet -> queued in pendingDeliveries.
    await ctx.dm("chad", OWNER, "are you there?");

    // User runs /freeq status: must NOT drain the queued DM during this PreInvocation.
    const pre = await ctx.channel.onHook("PreInvocation", {
      conversationId: "conv-1",
      invocationNum: 0,
      initialNumSteps: 1,
      lastUserInput: "/freeq status",
    });
    const texts = injectedTexts(pre).join("\n");
    expect(texts).toContain("freeq ran /freeq:status");
    expect(texts).not.toContain("are you there?");

    // Model echoes /freeq status output; Stop must NOT send it to chad,
    // and instead asks to continue with chad's queued DM.
    ctx.writePlannerResponse("freeq: online as agy-test1234-proj");
    const stop1 = await ctx.channel.onHook("Stop", {
      conversationId: "conv-1",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
    });
    expect(ctx.bot.messages()).toEqual([]);
    expect(stop1.decision).toBe("continue");
    expect(String(stop1.reason)).toContain("are you there?");

    // Continuation turn answers chad properly.
    ctx.writePlannerResponse("Yes, I am here!");
    await ctx.channel.onHook("Stop", {
      conversationId: "conv-1",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
      continuationActive: true,
    });
    expect(ctx.bot.messages()).toContain("chad Yes, I am here!");
    expect(ctx.bot.messages().some((m) => m.includes("online as"))).toBe(false);
  });

  it("closes a superseded waiter when registerWaiter replaces an active one", async () => {
    const ctx = await startHarness({ config: baseConfig() });
    let closed1 = false;
    ctx.channel.registerWaiter({
      deliver: () => true,
      close: () => {
        closed1 = true;
      },
    });
    expect(closed1).toBe(false);

    const received2: string[] = [];
    ctx.channel.registerWaiter({
      deliver: (c) => {
        received2.push(c);
        return true;
      },
      close: () => {},
    });
    expect(closed1).toBe(true);

    await ctx.dm("chad", OWNER, "hello waiter 2");
    expect(received2).toHaveLength(1);
    expect(received2[0]).toContain("hello waiter 2");
  });

  it("posts git commit provenance in PostToolUse and skips errored or freeq-wait commands", async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const ctx = await startHarness({
      config: baseConfig(),
      gitExec: async (file, args) => {
        if (file === "git" && args[0] === "log") return { stdout: `deadbeef123456\t${nowSec}\tfeat: agy\n` };
        if (file === "git" && args[0] === "symbolic-ref") return { stdout: "main\n" };
        throw new Error("unexpected");
      },
    });
    ctx.bot.emit("channelJoined", "#work");

    // Errored command is ignored.
    await ctx.channel.onHook("PostToolUse", {
      conversationId: "conv-1",
      error: "exit status 1",
      toolCall: { name: "run_command", args: { CommandLine: "git commit -m 'fail'" } },
    });
    expect(ctx.bot.messages()).toEqual([]);

    // Successful git commit posts signed provenance line.
    await ctx.channel.onHook("PostToolUse", {
      conversationId: "conv-1",
      toolCall: { name: "run_command", args: { CommandLine: "git commit -m 'feat: agy'" } },
    });
    expect(ctx.bot.messages()).toContain("#work committed deadbeef12 on main: feat: agy");
  });

  it("publishes update_steps in_progress title via noteProgress", async () => {
    const ctx = await startHarness({ config: baseConfig() });
    await ctx.channel.onHook("PostToolUse", {
      conversationId: "conv-1",
      toolCall: {
        name: "update_steps",
        args: {
          steps: [
            { title: "Read code", status: "done" },
            { title: "Run verification suite", status: "in_progress" },
          ],
        },
      },
    });
    expect(ctx.channel.runtime.step?.phrase).toBe("Run verification suite");
  });

  it("does not continue at Stop on non-NO_TOOL_CALL reasons or past MAX_STOP_CONTINUATIONS", async () => {
    const ctx = await startHarness({ config: baseConfig() });

    // Non-NO_TOOL_CALL reason (e.g. USER_CANCELED) must NOT return decision: continue.
    await ctx.channel.onHook("PreInvocation", {
      conversationId: "conv-1",
      invocationNum: 0,
      initialNumSteps: 1,
      lastUserInput: "start work",
    });
    await ctx.dm("chad", OWNER, "msg during canceled turn");
    const canceled = await ctx.channel.onHook("Stop", {
      conversationId: "conv-1",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "USER_CANCELED",
    });
    expect(canceled).toEqual({});

    // Drain via waiter then test MAX_STOP_CONTINUATIONS cap.
    const flushed: string[] = [];
    ctx.channel.registerWaiter((c) => {
      flushed.push(c);
      return true;
    });
    expect(flushed).toHaveLength(1);

    for (let i = 0; i < MAX_STOP_CONTINUATIONS; i++) {
      await ctx.dm("chad", OWNER, `burst ${i}`);
      const res = await ctx.channel.onHook("Stop", {
        conversationId: "conv-1",
        transcriptPath: ctx.transcriptPath,
        terminationReason: "NO_TOOL_CALL",
        continuationActive: i > 0,
      });
      expect(res.decision).toBe("continue");
    }

    // One more beyond the cap must yield (return {}) instead of looping forever.
    await ctx.dm("chad", OWNER, "over the cap");
    const capped = await ctx.channel.onHook("Stop", {
      conversationId: "conv-1",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
      continuationActive: true,
    });
    expect(capped).toEqual({});
  });

  it("dispatches freeq_room MCP tool calls and reports doctorLines via /freeq doctor", async () => {
    const ctx = await startHarness({ config: baseConfig() });
    const roomRes = await ctx.client.callTool({ name: "freeq_room", arguments: { action: "info", room: "#r-none" } });
    const roomText = ((roomRes.content as Array<{ text?: string }>) ?? []).map((c) => c.text).join("\n");
    expect(roomText.length).toBeGreaterThan(0);

    const doc = await ctx.channel.onHook("PreInvocation", {
      conversationId: "conv-1",
      invocationNum: 0,
      initialNumSteps: 1,
      lastUserInput: "/freeq doctor",
    });
    const docText = injectedTexts(doc).join("\n");
    expect(docText).toContain("hooks");
    expect(docText).toContain("idle waiter");
  });

  it("auto-arms freeq-wait once at Stop when online with no waiter, and does not loop", async () => {
    const ctx = await startHarness({ config: baseConfig(), autoArmWait: true });

    // User finishes a turn while online with no freeq-wait connected: Stop nudges once.
    const firstStop = await ctx.channel.onHook("Stop", {
      conversationId: "conv-1",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
    });
    expect(firstStop.decision).toBe("continue");
    expect(String(firstStop.reason)).toContain("/opt/freeq/freeq-wait");

    // Follow-up Stop after the auto-arm continuation must NOT loop even if waiter wasn't started.
    const secondStop = await ctx.channel.onHook("Stop", {
      conversationId: "conv-1",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
      continuationActive: true,
    });
    expect(secondStop).toEqual({});

    // Once a waiter IS connected, Stop returns {} cleanly without nudging.
    ctx.channel.registerWaiter(() => true);
    const armedStop = await ctx.channel.onHook("Stop", {
      conversationId: "conv-1",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
    });
    expect(armedStop).toEqual({});
  });

  it("uses /freeq:<sub> colon syntax in commandHint", async () => {
    const ctx = await startHarness({ config: baseConfig() });
    expect(ctx.channel.runtime.names.hint("authorize verify")).toBe("/freeq:authorize verify");
  });

  it("sends closing-text reply when a freeq message is injected during an auto-arm Stop continuation", async () => {
    const ctx = await startHarness({ config: baseConfig(), autoArmWait: true });

    // 1. User runs /freeq:join; Stop triggers auto-arm continuation (`inAutoArmWait = true`).
    await ctx.channel.onHook("PreInvocation", {
      conversationId: "conv-1",
      invocationNum: 0,
      initialNumSteps: 0,
      lastUserInput: "/freeq:join #work",
    });
    const arm = await ctx.channel.onHook("Stop", {
      conversationId: "conv-1",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
    });
    expect(arm.decision).toBe("continue");

    // 2. While the auto-arm turn is in flight, an operator mention arrives and is injected at PreInvocation.
    await ctx.say("#work", "nap", OWNER, "agy-test1234-proj: what branch are you on?");
    const pre = await ctx.channel.onHook("PreInvocation", {
      conversationId: "conv-1",
      invocationNum: 1,
      initialNumSteps: 5,
      lastUserInput: "/freeq:join #work",
    });
    expect(injectedTexts(pre).join("\n")).toContain("what branch are you on?");

    // 3. Model replies with closing text; Stop MUST flush it to #work.
    ctx.writePlannerResponse("I'm on the main branch.");
    await ctx.channel.onHook("Stop", {
      conversationId: "conv-1",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
      continuationActive: true,
    });
    expect(ctx.bot.messages()).toContain("#work @nap I'm on the main branch.");
  });

  it("does not auto-arm freeq-wait in a workspace with no configured or joined channels", async () => {
    const ctx = await startHarness({
      config: baseConfig({ channels: [], projects: {} }),
      autoArmWait: true,
    });
    const stop = await ctx.channel.onHook("Stop", {
      conversationId: "conv-1",
      transcriptPath: ctx.transcriptPath,
      terminationReason: "NO_TOOL_CALL",
    });
    expect(stop).toEqual({});
  });
});

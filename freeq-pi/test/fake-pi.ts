/**
 * A fake pi host and a fake bot-kit bot, for driving `extensions/freeq.ts`
 * with no pi process and no socket.
 *
 * The extension is the pi adapter plus most of freeq-pi's runtime, and it
 * had no tests. These fakes let a test load it the way pi does (call its
 * default export with an `ExtensionAPI`), fire pi's lifecycle events, run
 * the `freeq` tool and `/freeq` command, and drive the server side through
 * the bot's events, then read back what reached the model, the person and
 * the wire.
 *
 * Two modules are mocked for every test file that imports this one:
 * `@earendil-works/pi-coding-agent` (only `getAgentDir` and
 * `CONFIG_DIR_NAME` are used at run time) and `@freeq/bot-kit`, whose
 * `FreeqBot.create` returns the current fake bot (the extension never passes
 * `botFactory` to the connection, so the bot is swapped at the module).
 *
 * The tests here import nothing from `src/`: they pin the extension's
 * behaviour from the outside, so the modules underneath can move without a
 * pinning test changing.
 */

import { vi } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AgentRuntime } from "@freeq/harness-kit/runtime";
// The floor the extension's HTTP and ~/.freeq lookups land on: a fake fetch
// and a scratch HOME, installed from `setupFiles` before any import here.
import {
  defaultFetch,
  state as net,
  TEST_HOME,
  type FetchHandler,
} from "@freeq/harness-kit/test-setup";

// Real timer functions, captured before any test installs fake timers, so
// `settle()` can let promise chains run while the clock is frozen.
const realSetImmediate = globalThis.setImmediate;
const realSetTimeout = globalThis.setTimeout;

export type { FetchHandler };

/** Shared, mutable state the module mocks read from. */
const state: {
  agentDir: string;
  bot: FakeBot | undefined;
  /** What the mocked `RoomManager` constructor hands back, and what it was built with. */
  rooms: FakeRooms | undefined;
  roomOpts: Record<string, unknown> | undefined;
  /** The runtime the extension built, so `quiesce()` can await its handlers. */
  runtime: AgentRuntime | undefined;
} = {
  agentDir: "",
  bot: undefined,
  rooms: undefined,
  roomOpts: undefined,
  runtime: undefined,
};

vi.mock("@earendil-works/pi-coding-agent", () => ({
  CONFIG_DIR_NAME: ".pi",
  getAgentDir: () => state.agentDir,
}));

vi.mock("@freeq/bot-kit", async (orig) => ({
  ...(await orig<object>()),
  // The kit builds bot-kit's RoomManager over a real bot (one with a state
  // dir and a client that carries ciphers); this hands back the fake.
  RoomManager: class {
    constructor(opts: Record<string, unknown>) {
      state.roomOpts = opts;
      if (!state.rooms) throw new Error("fake-pi: no fake rooms installed");
      return state.rooms;
    }
  },
  FreeqBot: {
    create: async (opts: BotCreateOptions) => {
      const bot = state.bot;
      if (!bot) throw new Error("fake-pi: no fake bot installed");
      // A reconnect builds a new bot; the fake is reused, so it starts clean.
      bot.handlers = new Map();
      bot.created.push(opts);
      bot.nickValue = opts.nick;
      bot.createOpts = opts;
      return bot;
    },
  },
}));

// The extension creates its runtime and keeps it to itself; this subclass
// hands each instance to `state.runtime` so a test can wait on its handlers.
vi.mock("@freeq/harness-kit/runtime", async (orig) => {
  const real = await orig<typeof import("@freeq/harness-kit/runtime")>();
  return {
    ...real,
    AgentRuntime: class extends real.AgentRuntime {
      constructor(...args: ConstructorParameters<typeof real.AgentRuntime>) {
        super(...args);
        state.runtime = this;
      }
    },
  };
});

export interface BotCreateOptions {
  name: string;
  ownerDid: string;
  nick: string;
  url: string;
  root?: string;
  channels?: string[];
  initialStatus: string;
  mention: { matcher: (text: string, nick: string) => string | null };
  [k: string]: unknown;
}

export interface WireItem {
  kind: "join" | "raw" | "message" | "tagmsg" | "act";
  target: string;
  payload: unknown;
}

type Handler = (...a: unknown[]) => unknown;

/**
 * A bot-kit bot as far as `src/connection.ts` uses one. Everything the
 * extension puts on the wire lands in `sent`, in order.
 */
export class FakeBot {
  handlers = new Map<string, Handler[]>();
  sent: WireItem[] = [];
  states: Array<{ state: string; status?: string; task?: string }> = [];
  stopped: string[] = [];
  created: BotCreateOptions[] = [];
  createOpts: BotCreateOptions | undefined;
  nickValue: string | null = null;
  identity = { did: "did:key:zSelf" };
  provenance: { verified: boolean; reason: string; text: string } | null = null;
  /** Channels where bot-kit's mention cooldown is running. */
  cooling = new Set<string>();
  /** Next act event id to hand back; defaults to a fixed ULID-shaped id. */
  nextActIds: string[] = [];
  /** When set, `sendAct` rejects with this message. */
  failAct: string | undefined;
  /** Set when the test wants rooms: the kit only builds a room manager for a bot with one. */
  stateDir: string | undefined;

  client = ((self: FakeBot) => ({
    get nick(): string | null {
      return self.nickValue;
    },
    join: (channel: string) => this.sent.push({ kind: "join", target: channel, payload: null }),
    raw: (line: string) => this.sent.push({ kind: "raw", target: "", payload: line }),
    sendMessage: (target: string, text: string) =>
      this.sent.push({ kind: "message", target, payload: text }),
    sendTagmsg: (target: string, tags: Record<string, string>) =>
      this.sent.push({ kind: "tagmsg", target, payload: tags }),
    sendAct: async (target: string, tags: Record<string, string>, opts?: unknown) => {
      if (this.failAct) throw new Error(this.failAct);
      this.sent.push({ kind: "act", target, payload: tags });
      void opts;
      return this.nextActIds.shift() ?? "01JTASK0000000000000000000";
    },
    signing: { getPublicKey: () => "fake-pubkey" },
    // Enough of FreeqClient for the kit to hand this client to a RoomManager.
    on: () => undefined,
    setChannelCipher: () => undefined,
    getChannelCipher: () => null,
  }))(this);

  on(event: string, handler: Handler): this {
    this.handlers.set(event, [...(this.handlers.get(event) ?? []), handler]);
    return this;
  }
  async start(): Promise<this> {
    return this;
  }
  async stop(reason?: string): Promise<this> {
    this.stopped.push(reason ?? "");
    return this;
  }
  setState(state: string, status?: string, task?: string): void {
    this.states.push({ state, status, task });
  }
  /** bot-kit's mention check: the extension's matcher, plus a cooldown. */
  checkMention(channel: string, text: string): { kind: string; stripped?: string } {
    const stripped = this.createOpts?.mention.matcher(text, this.nickValue ?? "") ?? null;
    if (stripped === null) return { kind: "ignore" };
    if (this.cooling.has(channel.toLowerCase())) return { kind: "cooldown" };
    return { kind: "respond", stripped };
  }
  async resolveSenderDid(msg: { tags?: Record<string, string> }): Promise<string | null> {
    return msg.tags?.account ?? null;
  }
  /** Drive an event the way the server would. */
  emit(event: string, ...args: unknown[]): void {
    for (const h of this.handlers.get(event) ?? []) h(...args);
  }

  /** Wire items of one kind. */
  of(kind: WireItem["kind"]): WireItem[] {
    return this.sent.filter((s) => s.kind === kind);
  }
  /** PRIVMSGs as `target text` strings, the easiest shape to assert on. */
  messages(): string[] {
    return this.of("message").map((m) => `${m.target} ${String(m.payload)}`);
  }
}

/** One `pi.sendMessage` call: what reached the model, and how. */
export interface Delivery {
  msg: {
    customType: string;
    content: string;
    display: boolean;
    details: Record<string, unknown>;
  };
  opts: { deliverAs?: string; triggerTurn?: boolean };
}

export interface Notice {
  text: string;
  level: string;
}

export interface StartOptions {
  /** Written as `<agentDir>/freeq.json`. Omit for a fresh install. */
  config?: Record<string, unknown>;
  /** Project directory name; also the project name (no git repo). */
  project?: string;
  hasUI?: boolean;
  idle?: boolean;
  modelId?: string;
  /** Pre-existing session entries, for the task journal. */
  entries?: Array<{ type: string; customType?: string; data?: unknown }>;
  /** Fire `session_start` (default true). */
  start?: boolean;
  /** The server's HTTP API. Default: nothing assigned, no keys. */
  fetch?: FetchHandler;
  /** Give the bot a room manager (this fake). Default: no rooms. */
  rooms?: FakeRooms;
  /** `ctx.sessionManager.getSessionId()`. */
  sessionId?: string;
  /** `pi.getSessionName()`: the name `/name` gave the session, if any. */
  sessionName?: string;
  /** A pi from before `getSessionName` and `getSessionId` existed. */
  oldPi?: boolean;
}

/** An act event as the SDK hands one to bot-kit's `actEvent` listeners. */
export interface ActEvent {
  channel: string;
  from: string;
  did?: string;
  kind: string;
  verb: string;
  eventId: string;
  taskId: string;
  fields: Record<string, string>;
  tags: Record<string, string>;
  sigTag?: string;
  replayed: boolean;
}

/**
 * Build an act event. An opener (offer) has no `act-id` field and its event
 * id is the task id; every other verb names the task in `act-id`.
 */
export function actEvent(over: Partial<ActEvent> & { verb: string; taskId: string }): ActEvent {
  const opener = over.verb === "offer";
  return {
    channel: "#work",
    from: "peer",
    did: "did:plc:peer",
    kind: "handoff",
    eventId: opener ? over.taskId : `${over.taskId}-${over.verb}`,
    replayed: false,
    tags: {},
    ...over,
    fields: { ...(opener ? {} : { "act-id": over.taskId }), ...(over.fields ?? {}) },
  };
}

/** The owner DID every default config uses. */
export const OWNER = "did:plc:owner";

/** A config that connects on session start in project `proj`. */
export function baseConfig(over: Record<string, unknown> = {}): Record<string, unknown> {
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

/** Let fire-and-forget async work in the extension run to completion. */
export async function settle(rounds = 20): Promise<void> {
  for (let i = 0; i < rounds; i++) await new Promise((r) => realSetImmediate(r));
  // File writes (config, handoff store, offer queue) finish on the thread
  // pool, not in the check phase; give them a real moment too.
  await new Promise((r) => realSetTimeout(r, 5));
  for (let i = 0; i < rounds; i++) await new Promise((r) => realSetImmediate(r));
}

let loaded: ((pi: unknown) => void) | undefined;

/**
 * Load a fresh extension instance against a fake pi, with its own agent
 * directory and project directory, and (by default) fire `session_start`.
 */
export async function startPi(opts: StartOptions = {}) {
  const root = mkdtempSync(join(tmpdir(), "freeq-pi-pin-"));
  const agentDir = join(root, "agent");
  const cwd = join(root, opts.project ?? "proj");
  mkdirSync(agentDir, { recursive: true });
  mkdirSync(cwd, { recursive: true });
  if (opts.config) writeFileSync(join(agentDir, "freeq.json"), JSON.stringify(opts.config));
  state.agentDir = agentDir;
  net.fetch = opts.fetch ?? defaultFetch;
  net.fetched = [];
  const fakeBot = new FakeBot();
  state.bot = fakeBot;
  state.runtime = undefined;
  state.rooms = opts.rooms;
  state.roomOpts = undefined;
  if (opts.rooms) {
    fakeBot.stateDir = join(root, "bot-state");
    opts.rooms.bot = fakeBot;
  }

  const handlers = new Map<string, Handler[]>();
  const tools = new Map<string, any>();
  const commands = new Map<string, any>();
  const messageRenderers = new Map<string, any>();
  const entryRenderers = new Map<string, any>();
  const entries: Array<{ type: string; customType: string; data: unknown }> = [];
  const delivered: Delivery[] = [];
  const notices: Notice[] = [];
  const confirms: Array<{ title: string; body: string }> = [];
  /** Answers for the next `ctx.ui.confirm` calls, in order; default false. */
  const confirmAnswers: boolean[] = [];
  const widgets = new Map<string, unknown>();
  const statuses = new Map<string, string | undefined>();
  const titles: string[] = [];
  const autocomplete: Array<(current: any) => any> = [];
  /** When set, `pi.sendMessage` throws this. */
  let sendFails: string | undefined;

  const pi = {
    on: (event: string, h: Handler) => handlers.set(event, [...(handlers.get(event) ?? []), h]),
    registerTool: (t: any) => tools.set(t.name, t),
    registerCommand: (name: string, c: any) => commands.set(name, c),
    registerMessageRenderer: (type: string, r: any) => messageRenderers.set(type, r),
    registerEntryRenderer: (type: string, r: any) => entryRenderers.set(type, r),
    appendEntry: (customType: string, data: unknown) =>
      entries.push({ type: "custom", customType, data }),
    sendMessage: (msg: any, o: any) => {
      if (sendFails) throw new Error(sendFails);
      delivered.push({ msg, opts: o });
    },
    ...(opts.oldPi ? {} : { getSessionName: () => opts.sessionName }),
  };

  let idle = opts.idle ?? true;
  let modelId = opts.modelId ?? "test-model";
  const ctx = {
    cwd,
    get model() {
      return { id: modelId };
    },
    hasUI: opts.hasUI ?? false,
    ui: {
      notify: (text: string, level = "info") => notices.push({ text, level }),
      confirm: async (title: string, body: string) => {
        confirms.push({ title, body });
        return confirmAnswers.shift() ?? false;
      },
      setWidget: (key: string, content: unknown) => widgets.set(key, content),
      setStatus: (key: string, text: string | undefined) => statuses.set(key, text),
      setTitle: (t: string) => titles.push(t),
      addAutocompleteProvider: (f: (current: any) => any) => autocomplete.push(f),
    },
    isIdle: () => idle,
    isProjectTrusted: () => false,
    sessionManager: {
      getEntries: () => [...(opts.entries ?? []), ...entries],
      ...(opts.oldPi ? {} : { getSessionId: () => opts.sessionId ?? "019ad3f0-fake-pi-session" }),
    },
  };

  if (!loaded) loaded = (await import("../extensions/freeq.js")).default as (pi: unknown) => void;
  loaded(pi);

  /**
   * Wait until the extension stops producing output. Its inbound handlers are
   * fire-and-forget and await file writes, so a fixed number of ticks is not
   * enough; this awaits the runtime's in-flight handlers, then waits for the
   * wire, notices, deliveries, entries and confirmations to stay unchanged
   * across several real pauses (a handler can hand work to pi, such as a
   * confirm or a delivery, that finishes outside the runtime).
   */
  const activity = () =>
    fakeBot.sent.length + notices.length + delivered.length + entries.length + confirms.length +
    fakeBot.states.length + net.fetched.length;
  async function quiesce(): Promise<void> {
    let last = -1;
    let stable = 0;
    for (let i = 0; i < 200 && stable < 3; i++) {
      await state.runtime?.settled();
      await settle();
      const now = activity();
      stable = now === last ? stable + 1 : 0;
      last = now;
    }
  }

  async function fire(event: string, payload: unknown = {}): Promise<void> {
    for (const h of handlers.get(event) ?? []) await h(payload, ctx);
    await quiesce();
  }

  const h = {
    root,
    agentDir,
    cwd,
    pi,
    ctx,
    bot: fakeBot,
    handlers,
    tools,
    commands,
    messageRenderers,
    entryRenderers,
    entries,
    delivered,
    notices,
    confirms,
    confirmAnswers,
    widgets,
    statuses,
    titles,
    autocomplete,
    fire,
    quiesce,
    setIdle(v: boolean) {
      idle = v;
    },
    setModel(id: string) {
      modelId = id;
    },
    failSend(message: string | undefined) {
      sendFails = message;
    },
    /** Run `/freeq <args>`. */
    async command(args: string): Promise<void> {
      await commands.get("freeq").handler(args, ctx);
      await quiesce();
    },
    /** What the kit built the room manager with. */
    roomOpts(): Record<string, unknown> | undefined {
      return state.roomOpts;
    },
    /** Run the `freeq_room` tool and return its text. */
    async roomTool(params: Record<string, unknown>): Promise<string> {
      const r = await tools.get("freeq_room").execute("call-1", params, undefined, undefined, ctx);
      await quiesce();
      return r.content.map((c: { text: string }) => c.text).join("\n");
    },
    /** Run the `freeq` tool and return its text. */
    async tool(params: Record<string, unknown>): Promise<string> {
      const r = await tools.get("freeq").execute("call-1", params, undefined, undefined, ctx);
      await quiesce();
      return r.content.map((c: { text: string }) => c.text).join("\n");
    },
    /** A direct message from `from`, whose server-resolved DID is `did`. */
    async dm(from: string, did: string | null, text: string): Promise<void> {
      fakeBot.emit("message", from, { from, text, isSelf: false, tags: did ? { account: did } : {} });
      await quiesce();
    },
    /** A channel message. */
    async say(channel: string, from: string, did: string | null, text: string): Promise<void> {
      fakeBot.emit("message", channel, {
        from,
        text,
        isSelf: false,
        tags: did ? { account: did } : {},
      });
      await quiesce();
    },
    /** Notices whose text contains `s`. */
    noticesWith(s: string): Notice[] {
      return notices.filter((n) => n.text.includes(s));
    },
    /** The last notice. */
    lastNotice(): Notice | undefined {
      return notices[notices.length - 1];
    },
    /** A pi turn: turn_start, then turn_end with this text (and tool calls). */
    async turn(text: string, opts2: { toolCalls?: boolean } = {}): Promise<void> {
      await fire("turn_start");
      const content: unknown[] = [];
      if (text) content.push({ type: "text", text });
      if (opts2.toolCalls) content.push({ type: "toolCall", id: "t1", name: "bash", arguments: {} });
      await fire("turn_end", { message: { role: "assistant", content } });
    },
    async shutdown(): Promise<void> {
      await fire("session_shutdown");
    },
    /** A task event arriving from the server. */
    async act(ev: ActEvent): Promise<void> {
      fakeBot.emit("actEvent", ev);
      await quiesce();
    },
    /** A peer's `pi_ask` arriving, with the server-resolved DID. */
    async ask(from: string, did: string | null, question: string, req = "req-1"): Promise<void> {
      fakeBot.emit("coordinationEvent", {
        eventType: "pi_ask",
        from,
        did: did ?? undefined,
        channel: from,
        payload: { req, q: question },
        tags: did ? { account: did } : {},
      });
      await quiesce();
    },
    /** A peer agent's hello, which makes it an agent in `peers`. */
    async hello(from: string, did: string, meta: Record<string, string> = {}, channel = "#work"): Promise<void> {
      fakeBot.emit("coordinationEvent", {
        eventType: "pi_hello",
        from,
        did,
        channel,
        payload: { v: 1, meta, did, agent: "pi" },
        tags: { account: did },
      });
      await quiesce();
    },
    /** Replies to inbound asks we sent, decoded: `{ to, req, a?, err? }`. */
    askReplies(): Array<{ to: string; req: string; a?: string; err?: string }> {
      return fakeBot
        .of("tagmsg")
        .filter((t) => (t.payload as Record<string, string>)["+freeq.at/event"] === "pi_ask_reply")
        .map((t) => ({
          to: t.target,
          ...JSON.parse(decodeURIComponent((t.payload as Record<string, string>)["+freeq.at/payload"]!)),
        }));
    },
    /** URLs the extension fetched. */
    fetched(): string[] {
      return [...net.fetched];
    },
    /**
     * Replace what differs between runs, so text pins stably: the scratch
     * root and HOME (`<root>`, `<home>`) and this process's pid (`<pid>`).
     */
    norm(text: string): string {
      return norm(text);
    },
    /** Notices as `level: text`, normalized. */
    noticeTexts(): string[] {
      return notices.map((n) => `${n.level}: ${norm(n.text)}`);
    },
  };

  function norm(text: string): string {
    return text
      .split(root).join("<root>")
      .split(TEST_HOME).join("<home>")
      .replace(new RegExp(`\\b${process.pid}\\b`, "g"), "<pid>");
  }

  if (opts.start ?? true) await fire("session_start");
  return h;
}

export type Pi = Awaited<ReturnType<typeof startPi>>;

/**
 * bot-kit's RoomManager as the kit drives it: holds keys for `keys`, seals
 * to us on the next `loadKeys` for `sealable`, and records every call. Its
 * JOINs go through the fake bot's wire like any other.
 */
export class FakeRooms {
  bot: FakeBot | undefined;
  keys = new Set<string>();
  sealable = new Set<string>();
  calls: string[] = [];
  nextChannel = "#r-quiet-copper-fox";
  channels(): string[] {
    return [...this.keys];
  }
  isRoom(channel: string): boolean {
    return this.keys.has(channel.toLowerCase());
  }
  async ensurePreKeyPublished(): Promise<void> {
    this.calls.push("prekey");
  }
  async create(opts: { topic?: string; beforeJoin?: (c: string) => void } = {}) {
    this.calls.push(`create ${opts.topic ?? ""}`.trim());
    const channel = this.nextChannel;
    opts.beforeJoin?.(channel);
    this.bot?.client.join(channel);
    this.bot?.emit("channelJoined", channel);
    this.keys.add(channel);
    const url = `https://test.invalid/r/${channel.slice(1)}#tok_abc`;
    return { channel, invite: "tok_abc", url, expiresAt: 1_800_000_000 };
  }
  async join(link: { channel: string; token: string | null }) {
    this.calls.push(`join ${link.channel} ${link.token ?? "-"}`);
    this.bot?.client.join(link.channel);
    this.bot?.emit("channelJoined", link.channel);
    return { channel: link.channel, ready: await this.loadKeys(link.channel) };
  }
  async loadKeys(channel: string): Promise<boolean> {
    this.calls.push(`load ${channel}`);
    if (this.sealable.has(channel)) this.keys.add(channel);
    return this.keys.has(channel);
  }
  async stewardPass(channel: string) {
    this.calls.push(`steward ${channel}`);
    return { sealed: [] as string[], skipped: [] as Array<{ did: string; reason: string }> };
  }
  async rotate(channel: string): Promise<number> {
    this.calls.push(`rotate ${channel}`);
    return 2;
  }
  async removeMember(channel: string, did: string): Promise<void> {
    this.calls.push(`remove ${channel} ${did}`);
  }
  async keep(channel: string): Promise<number> {
    this.calls.push(`keep ${channel}`);
    return 1_900_000_000;
  }
  async info(channel: string) {
    this.calls.push(`info ${channel}`);
    return {
      channel,
      topic: null,
      founder_did: "did:key:zSelf",
      created_at: 1_700_000_000,
      last_activity: 1_700_000_000,
      expires_at: 1_700_086_400,
      latest_epoch: 1,
      members: [{ did: "did:key:zSelf", joined_at: 1, online: true, epochs: [1] }],
    };
  }
  async invite(channel: string, opts: { ttlSecs?: number; maxUses?: number } = {}) {
    this.calls.push(`invite ${channel} ${opts.ttlSecs ?? "-"} ${opts.maxUses ?? "-"}`);
    return { invite: "tok_new", url: `https://test.invalid/r/${channel.slice(1)}#tok_new`, expiresAt: 1_700_000_000 };
  }
  async revokeInvites(channel: string): Promise<number> {
    this.calls.push(`revoke ${channel}`);
    return 1;
  }
}

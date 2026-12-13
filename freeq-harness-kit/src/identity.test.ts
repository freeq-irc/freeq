import { describe, it, expect } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  SESSIONS_DIR,
  adoptSessionKey,
  displayNick,
  pruneSessionIdentities,
  sessionIdentity,
  sessionNick,
} from "./identity.js";
import { agentNick, botName, defaultNick, nickProblem, projectBotName, projectNick, projectSlug,
  legacyProjectSlug,
  resolveBotName,
  SLUG_MAX,
} from "./identity.js";

describe("per-project identities", () => {
  it("gives each project its own state dir and nick, under the same owner", () => {
    const music = projectBotName("abcd1234", "music");
    const work = projectBotName("abcd1234", "freeq");
    expect(music).not.toBe(work);
    expect(music).toBe("pi-abcd1234-music");
    expect(projectNick("chad-bot", "music")).toBe("chad-bot-music");
    expect(projectNick("chad-bot", "freeq")).toBe("chad-bot-freeq");
  });

  it("is stable across restarts: the same project always derives the same identity", () => {
    expect(projectBotName("abcd1234", "freeq")).toBe(projectBotName("abcd1234", "freeq"));
    expect(projectNick("chad-bot", "freeq")).toBe(projectNick("chad-bot", "freeq"));
  });

  it("falls back to the installation identity when there is no project", () => {
    expect(projectBotName("abcd1234", undefined)).toBe(botName("abcd1234"));
    expect(projectNick("chad-bot", undefined)).toBe("chad-bot");
  });

  it("keeps a long project name distinct without making it unreadable", () => {
    // Was: anything over 12 chars became 8 hex. That is unique and stable and
    // tells the owner nothing, and most repository names are longer than 12.
    // Now the stem survives and four hex of the FULL name keeps it distinct.
    const a = projectSlug("a-very-long-project-name-indeed")!;
    const b = projectSlug("a-very-long-project-name-indeed-2")!;
    expect(a).not.toBe(b);
    expect(a.startsWith("a-very-long")).toBe(true);
    expect(a.length).toBeLessThanOrEqual(SLUG_MAX);
  });

  it("keeps the project visible in the nick even when the base is long", () => {
    const nick = projectNick("a-ridiculously-long-installation-nick", "music");
    expect(nick.endsWith("-music")).toBe(true);
    expect(nick.length).toBeLessThanOrEqual(30);
  });

  it("never produces an invalid IRC nick", () => {
    for (const p of ["My Project!!!", "../../etc", "😀", "", "a b c"]) {
      const nick = projectNick("chad-bot", p || undefined);
      expect(nick).toMatch(/^[A-Za-z[\]{}\\^`|][A-Za-z0-9_\-[\]{}\\^`|]*$/);
    }
  });
});

describe("readable project slugs", () => {
  it("uses the name itself when it fits", () => {
    // The old rule hashed anything over 12 characters, so 'my-new-project'
    // became '278cc566' — the first thing a stranger saw of their own agent.
    expect(projectSlug("freeq")).toBe("freeq");
    expect(projectSlug("my-new-project")).toBe("my-new-project");
    expect(projectSlug("Freeq Fabric")).toBe("freeq-fabric");
  });

  it("truncates long names readably and keeps them distinct", () => {
    const a = projectSlug("some-really-long-project-name")!;
    const b = projectSlug("some-really-long-project-other")!;
    expect(a.startsWith("some-really")).toBe(true);
    expect(a.length).toBeLessThanOrEqual(SLUG_MAX);
    // The hash is over the FULL name, so a shared prefix does not collide.
    expect(a).not.toBe(b);
  });

  it("keeps an identity that already exists under the old name", () => {
    // A slug names a keypair and a registered nick. Renaming on upgrade would
    // bring the agent back as a stranger with a new DID.
    const legacy = `pi-inst-${legacyProjectSlug("my-new-project")}`;
    expect(resolveBotName("inst", "my-new-project", (n) => n === legacy)).toBe(legacy);
    // With nothing on disk, new projects get the readable form.
    expect(resolveBotName("inst", "my-new-project", () => false)).toBe("pi-inst-my-new-project");
  });
});

describe("identity prefix", () => {
  it("defaults to pi and takes a harness's prefix", () => {
    expect(botName("abcd1234")).toBe("pi-abcd1234");
    expect(botName("abcd1234", "cc")).toBe("cc-abcd1234");
    expect(defaultNick("abcd1234")).toBe("pi-abcd1234");
    expect(defaultNick("abcd1234", "cc")).toBe("cc-abcd1234");
    expect(projectBotName("abcd1234", "freeq", "cc")).toBe("cc-abcd1234-freeq");
    expect(resolveBotName("abcd1234", "freeq", () => false, "cc")).toBe("cc-abcd1234-freeq");
  });
});

describe("agent nicks people can type", () => {
  it("drops the install hash from the generated name, keeps a chosen base", () => {
    expect(agentNick(undefined, "6302f17c", "freeq", "cc")).toBe("cc-freeq");
    // What login writes is the generated base; it is not a choice.
    expect(agentNick("cc-6302f17c", "6302f17c", "freeq", "cc")).toBe("cc-freeq");
    expect(agentNick("chad-bot", "6302f17c", "freeq", "cc")).toBe("chad-bot-freeq");
    expect(agentNick(undefined, "6302f17c", undefined, "cc")).toBe("cc-6302f17c");
  });

  it("says why a name cannot be a nick instead of mangling it", () => {
    expect(nickProblem("claude")).toBeUndefined();
    expect(nickProblem("fq_2-b")).toBeUndefined();
    expect(nickProblem("my agent")).toMatch(/letters, digits/);
    expect(nickProblem("9lives")).toMatch(/starts with a letter/);
    expect(nickProblem("x".repeat(31))).toMatch(/at most 30/);
    expect(nickProblem("")).toMatch(/empty/);
  });
});

describe("per-session identities", () => {
  const session = (key: string) => sessionIdentity({ FREEQ_AGENT_KEY: key })!;

  it("is off unless FREEQ_AGENT_KEY names a session", () => {
    expect(sessionIdentity({})).toBeUndefined();
    expect(sessionIdentity({ FREEQ_AGENT_KEY: "" })).toBeUndefined();
    expect(sessionIdentity({ FREEQ_AGENT_KEY: "   " })).toBeUndefined();
    // What `env.X = String(missing)` leaves behind is not a session.
    expect(sessionIdentity({ FREEQ_AGENT_KEY: "undefined" })).toBeUndefined();
    expect(sessionIdentity({ FREEQ_AGENT_KEY: "null" })).toBeUndefined();
  });

  it("derives a stable key that never contains the session id", () => {
    const a = session("019ad3f0-1234-7abc-9def-000000000001");
    expect(a).toEqual(session("019ad3f0-1234-7abc-9def-000000000001"));
    expect(a.key).toMatch(/^[0-9a-f]{12}$/);
    expect(a.tag).toBe(a.key.slice(0, 4));
    expect(session("019ad3f0-1234-7abc-9def-000000000002").key).not.toBe(a.key);
    // Path-safe whatever the launcher put there.
    expect(session("../../etc/passwd").key).toMatch(/^[0-9a-f]{12}$/);
  });

  it("adopts the harness session id only when opted in, and never a missing one", () => {
    const off: NodeJS.ProcessEnv = {};
    expect(adoptSessionKey(off, "sess-1")).toBe(false);
    expect(off.FREEQ_AGENT_KEY).toBeUndefined();

    const on: NodeJS.ProcessEnv = { FREEQ_AGENT_PER_SESSION: "1" };
    expect(adoptSessionKey(on, "sess-1")).toBe(true);
    expect(on.FREEQ_AGENT_KEY).toBe("sess-1");

    // No session id: no key, so the agent stays the project's. This used to
    // assign the string "undefined" and make every such session one agent.
    for (const missing of [undefined, "", "  "]) {
      const env: NodeJS.ProcessEnv = { FREEQ_AGENT_PER_SESSION: "1" };
      expect(adoptSessionKey(env, missing)).toBe(false);
      expect("FREEQ_AGENT_KEY" in env).toBe(false);
    }
    const bad: NodeJS.ProcessEnv = { FREEQ_AGENT_PER_SESSION: "1", FREEQ_AGENT_KEY: "undefined" };
    expect(adoptSessionKey(bad, undefined)).toBe(false);
  });

  it("keeps a launcher's key unless told to replace it", () => {
    const env: NodeJS.ProcessEnv = { FREEQ_AGENT_PER_SESSION: "1", FREEQ_AGENT_KEY: "from-launcher" };
    expect(adoptSessionKey(env, "sess-1")).toBe(true);
    expect(env.FREEQ_AGENT_KEY).toBe("from-launcher");
    expect(adoptSessionKey(env, "sess-2", true)).toBe(true);
    expect(env.FREEQ_AGENT_KEY).toBe("sess-2");
    // A launcher's key works without the harness opt-in too.
    expect(adoptSessionKey({ FREEQ_AGENT_KEY: "from-launcher" }, "sess-1")).toBe(true);
  });

  it("coerces a display name into a nick, or gives up", () => {
    expect(displayNick("My Tab (2)")).toBe("My-Tab-2");
    expect(displayNick("  42 fix the bug ")).toBe("fix-the-bug");
    expect(displayNick("x".repeat(40))).toBe("x".repeat(30));
    expect(displayNick("!!!")).toBeUndefined();
    expect(displayNick("")).toBeUndefined();
    expect(displayNick(undefined)).toBeUndefined();
    expect(nickProblem(displayNick("a b c — d")!)).toBeUndefined();
  });

  it("names a session after FREEQ_AGENT_NICK, else the project's agent plus a short tag", () => {
    const s = session("019ad3f0-1234-7abc-9def-000000000001");
    expect(sessionNick(s, "cc-freeq", {})).toBe(`cc-freeq-${s.tag}`);
    expect(sessionNick(s, "cc-freeq", { FREEQ_AGENT_NICK: "review tab" })).toBe("review-tab");
    // An unusable name falls back rather than registering garbage.
    expect(sessionNick(s, "cc-freeq", { FREEQ_AGENT_NICK: "???" })).toBe(`cc-freeq-${s.tag}`);
    const long = sessionNick(s, "a".repeat(30), {});
    expect(long).toHaveLength(30);
    expect(long.endsWith(`-${s.tag}`)).toBe(true);
    expect(nickProblem(long)).toBeUndefined();
  });
});

describe("pruneSessionIdentities", () => {
  const DAY = 24 * 60 * 60 * 1000;
  const PREFIX = "pi-abcd1234-";

  /** A bots root with a `sessions/` directory, and a way to make aged identities in either. */
  function botsRoot() {
    const root = mkdtempSync(join(tmpdir(), "freeq-prune-"));
    const sessions = join(root, SESSIONS_DIR);
    mkdirSync(sessions);
    const make = (parent: string, name: string, ageDays: number): string => {
      const dir = join(parent, name);
      mkdirSync(dir);
      writeFileSync(join(dir, "agent.key"), "seed");
      const at = new Date(Date.now() - ageDays * DAY);
      utimesSync(join(dir, "agent.key"), at, at);
      utimesSync(dir, at, at);
      return dir;
    };
    return { root, sessions, make };
  }

  it("removes session identities unused for the TTL and keeps the rest", () => {
    const { sessions, make } = botsRoot();
    const stale = make(sessions, `${PREFIX}aaaaaaaaaaaa`, 45);
    const fresh = make(sessions, `${PREFIX}bbbbbbbbbbbb`, 3);
    const mine = make(sessions, `${PREFIX}cccccccccccc`, 400);
    const otherInstall = make(sessions, "pi-ffff0000-dddddddddddd", 400);
    const otherHarness = make(sessions, "cc-abcd1234-eeeeeeeeeeee", 400);

    expect(pruneSessionIdentities(sessions, { prefix: PREFIX, keep: `${PREFIX}cccccccccccc` })).toEqual([
      `${PREFIX}aaaaaaaaaaaa`,
    ]);
    expect(existsSync(stale)).toBe(false);
    for (const kept of [fresh, mine, otherInstall, otherHarness]) expect(existsSync(kept)).toBe(true);
  });

  it("counts a recently used key as use, whatever the directory's own mtime says", () => {
    const { sessions, make } = botsRoot();
    const dir = make(sessions, `${PREFIX}aaaaaaaaaaaa`, 45);
    const now = new Date();
    utimesSync(join(dir, "agent.key"), now, now);
    expect(pruneSessionIdentities(sessions, { prefix: PREFIX })).toEqual([]);
    expect(existsSync(dir)).toBe(true);
  });

  it("cannot be pointed at project identities", () => {
    // Project identities live in the bots root itself. However old they are,
    // and whatever prefix is asked for, a prune there removes nothing.
    const { root, sessions, make } = botsRoot();
    const project = make(root, `${PREFIX}freeq`, 4000);
    const legacy = make(root, "pi-abcd1234", 4000);
    expect(pruneSessionIdentities(root, { prefix: PREFIX })).toEqual([]);
    expect(pruneSessionIdentities(root, { prefix: "pi-" })).toEqual([]);
    expect(pruneSessionIdentities(join(sessions, ".."), { prefix: PREFIX })).toEqual([]);
    // Pruning the sessions directory does not reach up into it either.
    expect(pruneSessionIdentities(sessions, { prefix: PREFIX })).toEqual([]);
    expect(existsSync(project)).toBe(true);
    expect(existsSync(legacy)).toBe(true);
    // And an empty prefix, which would match everything, matches nothing.
    const stale = make(sessions, `${PREFIX}aaaaaaaaaaaa`, 45);
    expect(pruneSessionIdentities(sessions, { prefix: "" })).toEqual([]);
    expect(existsSync(stale)).toBe(true);
  });

  it("does not follow a link out of the sessions directory", () => {
    const { root, sessions, make } = botsRoot();
    const project = make(root, `${PREFIX}freeq`, 4000);
    symlinkSync(project, join(sessions, `${PREFIX}linked`));
    expect(pruneSessionIdentities(sessions, { prefix: PREFIX })).toEqual([]);
    expect(existsSync(join(project, "agent.key"))).toBe(true);
  });

  it("is quiet when there is no sessions directory", () => {
    expect(pruneSessionIdentities(join(tmpdir(), "freeq-no-such-dir", SESSIONS_DIR), { prefix: PREFIX })).toEqual([]);
  });
});

/**
 * Pins: the opt-in per-session agent (`FREEQ_AGENT_PER_SESSION=1`) as pi
 * wires it, and above all that with the opt-in off nothing about the
 * project's agent changes, whatever the session is called.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { sessionIdentity } from "@freeq/harness-kit/identity";
import { baseConfig, startPi, type FakeBot } from "./fake-pi.js";

const SESSION = "019ad3f0-1234-7abc-9def-0000000000aa";

afterEach(() => {
  delete process.env.FREEQ_AGENT_PER_SESSION;
  delete process.env.FREEQ_AGENT_KEY;
  delete process.env.FREEQ_AGENT_NICK;
});

/** Have the fake server accept every NICK, as freeq does for a free name. */
function answersNick(bot: FakeBot): void {
  bot.client.raw = (line: string) => {
    bot.sent.push({ kind: "raw", target: "", payload: line });
    const m = /^NICK (\S+)$/.exec(line);
    if (!m) return 0;
    bot.nickValue = m[1]!;
    bot.emit("nickChanged", m[1]);
    return 0;
  };
}

const nicksSent = (bot: FakeBot): string[] =>
  bot.of("raw").map((r) => String(r.payload)).filter((l) => l.startsWith("NICK "));

describe("without the opt-in", () => {
  it("a named session is still the project's agent, under the project's name", async () => {
    const h = await startPi({ config: baseConfig(), sessionId: SESSION, sessionName: "my review tab" });
    const o = h.bot.createOpts!;
    expect({ name: o.name, nick: o.nick }).toEqual({ name: "pi-test1234-proj", nick: "pi-proj" });
    expect(h.norm(o.root as string)).toBe("<home>/.freeq/bots");
    expect(process.env.FREEQ_AGENT_KEY).toBeUndefined();
    expect(process.env.FREEQ_AGENT_NICK).toBeUndefined();
  });

  it("naming the session renames nothing and writes nothing", async () => {
    const h = await startPi({ config: baseConfig() });
    answersNick(h.bot);
    const before = readFileSync(join(h.agentDir, "freeq.json"), "utf8");
    h.notices.length = 0;
    await h.fire("session_info_changed", { name: "my review tab" });
    expect(nicksSent(h.bot)).toEqual([]);
    expect(h.notices).toEqual([]);
    expect(readFileSync(join(h.agentDir, "freeq.json"), "utf8")).toBe(before);
    expect(process.env.FREEQ_AGENT_NICK).toBeUndefined();
  });

  it("starts on a pi that has neither getSessionName nor getSessionId", async () => {
    const h = await startPi({ config: baseConfig(), oldPi: true });
    expect(h.bot.createOpts!.name).toBe("pi-test1234-proj");
    expect(h.notices).toEqual([]);
  });
});

describe("with FREEQ_AGENT_PER_SESSION=1", () => {
  it("the session is its own agent, named after the session, in the project's channels", async () => {
    process.env.FREEQ_AGENT_PER_SESSION = "1";
    const h = await startPi({ config: baseConfig(), sessionId: SESSION, sessionName: "my review tab" });
    const { key } = sessionIdentity({ FREEQ_AGENT_KEY: SESSION })!;
    const o = h.bot.createOpts!;
    expect({ name: o.name, nick: o.nick, channels: o.channels, initialStatus: o.initialStatus }).toEqual({
      name: `pi-test1234-${key}`,
      nick: "my-review-tab",
      channels: ["#work"],
      initialStatus: "project=proj model=test-model",
    });
    expect(h.norm(o.root as string)).toBe("<home>/.freeq/bots/sessions");
    // The session id stays on this machine.
    expect(JSON.stringify(o)).not.toContain("019ad3f0");
  });

  it("an unnamed session gets the project agent's name and a short tag", async () => {
    process.env.FREEQ_AGENT_PER_SESSION = "1";
    const h = await startPi({ config: baseConfig(), sessionId: SESSION });
    const { tag } = sessionIdentity({ FREEQ_AGENT_KEY: SESSION })!;
    expect(h.bot.createOpts!.nick).toBe(`pi-proj-${tag}`);
  });

  it("/name renames this session's agent and leaves the project's settings alone", async () => {
    process.env.FREEQ_AGENT_PER_SESSION = "1";
    const h = await startPi({ config: baseConfig(), sessionId: SESSION });
    answersNick(h.bot);
    const before = readFileSync(join(h.agentDir, "freeq.json"), "utf8");
    h.notices.length = 0;
    await h.fire("session_info_changed", { name: "My Review Tab!" });
    expect(nicksSent(h.bot)).toEqual(["NICK My-Review-Tab"]);
    expect(h.notices.at(-1)!.text).toContain("this agent is now My-Review-Tab");
    expect(readFileSync(join(h.agentDir, "freeq.json"), "utf8")).toBe(before);
    // The same name again is not a second rename.
    await h.fire("session_info_changed", { name: "My Review Tab!" });
    expect(nicksSent(h.bot)).toEqual(["NICK My-Review-Tab"]);
  });

  it("falls back to the project's agent on a pi with no session id to key by", async () => {
    process.env.FREEQ_AGENT_PER_SESSION = "1";
    const h = await startPi({ config: baseConfig(), oldPi: true });
    const o = h.bot.createOpts!;
    expect({ name: o.name, nick: o.nick }).toEqual({ name: "pi-test1234-proj", nick: "pi-proj" });
    expect(process.env.FREEQ_AGENT_KEY).toBeUndefined();
  });

  it("stays dormant in a project the installation does not know", async () => {
    process.env.FREEQ_AGENT_PER_SESSION = "1";
    const h = await startPi({ config: baseConfig({ projects: undefined }), project: "scratch-session", sessionId: SESSION });
    expect(h.bot.created).toEqual([]);
    expect(h.notices).toEqual([]);
  });
});

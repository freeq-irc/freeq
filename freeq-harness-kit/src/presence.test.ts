import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  normalizeRemote,
  formatStatus,
  parseStatus,
  describeMeta,
  collectSessionMeta,
  looksLikePath,
  type SessionMeta,
} from "./presence.js";

describe("normalizeRemote", () => {
  it("normalizes the common remote forms to host/owner/repo", () => {
    const cases: Array<[string, string]> = [
      ["git@github.com:freeq-irc/freeq.git", "github.com/freeq-irc/freeq"],
      ["https://github.com/freeq-irc/freeq.git", "github.com/freeq-irc/freeq"],
      ["https://github.com/freeq-irc/freeq", "github.com/freeq-irc/freeq"],
      ["ssh://git@github.com/freeq-irc/freeq.git", "github.com/freeq-irc/freeq"],
    ];
    for (const [input, want] of cases) expect(normalizeRemote(input)).toBe(want);
  });

  it("strips embedded credentials", () => {
    // A token in a remote URL must never reach the network as presence.
    expect(normalizeRemote("https://user:ghp_secret@github.com/o/r.git")).toBe("github.com/o/r");
    expect(normalizeRemote("https://user:ghp_secret@github.com/o/r.git")).not.toContain("ghp_secret");
  });

  it("returns undefined for empty input", () => {
    expect(normalizeRemote(undefined)).toBeUndefined();
    expect(normalizeRemote("   ")).toBeUndefined();
  });
});

describe("formatStatus / parseStatus", () => {
  it("round-trips metadata", () => {
    const meta: SessionMeta = {
      project: "freeq",
      repo: "github.com/freeq-irc/freeq",
      branch: "main",
      model: "claude-opus-5",
    };
    expect(parseStatus(formatStatus(meta))).toEqual(meta);
  });

  it("drops values containing spaces or semicolons (presence is delimited)", () => {
    expect(formatStatus({ project: "two words" })).toBe("");
    expect(formatStatus({ branch: "a;b" })).toBe("");
  });

  it("never emits an absolute path", () => {
    // Defence in depth: SessionMeta has no path field, but if one were ever
    // added, formatStatus must not leak it. (M0 leaked a path via the answer
    // path; presence must not be a second route.)
    const sneaky = { project: "/Users/chad/src/freeq" } as unknown as SessionMeta;
    expect(formatStatus(sneaky)).toBe("");
    const win = { project: "C:\\Users\\chad\\src" } as unknown as SessionMeta;
    expect(formatStatus(win)).toBe("");
  });

  it("ignores unknown keys when parsing", () => {
    expect(parseStatus("project=freeq cwd=/Users/chad evil=1")).toEqual({ project: "freeq" });
  });

  it("tolerates junk", () => {
    expect(parseStatus(undefined)).toEqual({});
    expect(parseStatus("")).toEqual({});
    expect(parseStatus("=nokey novalue=")).toEqual({});
  });
});

describe("collectSessionMeta", () => {
  it("advertises repo/branch/project but never a path", async () => {
    // A repository of our own, so the project name does not depend on what
    // the checkout running the tests happens to be called. Started from a
    // subdirectory: the project is the repository root's name, not the cwd's.
    const root = join(mkdtempSync(join(tmpdir(), "freeq-presence-")), "pinned-proj");
    const cwd = join(root, "src", "deep");
    mkdirSync(cwd, { recursive: true });
    const git = (...args: string[]) => execFileSync("git", args, { cwd: root, stdio: "ignore" });
    git("init", "-q", "-b", "trunk");
    git("remote", "add", "origin", "git@github.com:freeq-irc/freeq.git");
    git("-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "init");

    const meta = await collectSessionMeta({ cwd, model: "test-model" });
    const serialized = JSON.stringify(meta);
    expect(serialized).not.toContain("/Users/");
    expect(serialized).not.toContain(root);
    expect(meta).not.toHaveProperty("cwd");
    expect(meta.project).toBe("pinned-proj");
    expect(meta.repo).toBe("github.com/freeq-irc/freeq");
    expect(meta.branch).toBe("trunk");
    expect(meta.model).toBe("test-model");
  });

  it("reports the project, never the session key, when FREEQ_AGENT_KEY is set", async () => {
    // The session key selects the identity; what goes out in PRESENCE as
    // `project=` is still the project, and the session id stays on the machine.
    const cwd = mkdtempSync(join(tmpdir(), "freeq-presence-key-"));
    const plain = (await collectSessionMeta({ cwd })).project;
    process.env.FREEQ_AGENT_KEY = "019ad3f0-session";
    try {
      const meta = await collectSessionMeta({ cwd });
      expect(meta.project).toBe(plain);
      expect(JSON.stringify(meta)).not.toContain("019ad3f0");
    } finally {
      delete process.env.FREEQ_AGENT_KEY;
    }
  });
});

describe("describeMeta", () => {
  it("summarizes", () => {
    expect(describeMeta({ project: "freeq", branch: "main", model: "m" })).toBe("freeq @main · m");
  });
  it("handles empty", () => {
    expect(describeMeta({})).toBe("no metadata");
  });
});

describe("looksLikePath", () => {
  it("catches every absolute-path form we might leak", () => {
    for (const p of [
      "/Users/chad/src/freeq",
      "/etc/passwd",
      "~/src/freeq",
      "C:\\Users\\chad",
      "c:/Users/chad",
      "\\\\server\\share",
    ]) {
      expect(looksLikePath(p)).toBe(true);
    }
  });

  it("does not flag legitimate values", () => {
    for (const ok of ["freeq", "github.com/freeq-irc/freeq", "main", "claude-opus-5", "feat/x"]) {
      expect(looksLikePath(ok)).toBe(false);
    }
  });
});

describe("what a peer is doing", () => {
  it("round-trips prose through a space-separated k=v wire format", () => {
    const wire = formatStatus({ project: "freeq", branch: "main", doing: "answering zapnap" });
    expect(wire).toContain("doing=answering+zapnap");
    expect(wire).toContain("project=freeq");
    const back = parseStatus(wire);
    expect(back.doing).toBe("answering zapnap");
    expect(back.project).toBe("freeq");
  });

  it("keeps metadata and work label in one string instead of overwriting", () => {
    // The bug: setWorkState and updateMeta wrote the same presence slot, so a
    // peer saw project/branch/model OR the work label, never both.
    const meta = { project: "freeq", branch: "main", model: "sonnet" };
    const both = parseStatus(formatStatus({ ...meta, doing: "handoff: fix parser" }));
    expect(both.project).toBe("freeq");
    expect(both.model).toBe("sonnet");
    expect(both.doing).toBe("handoff: fix parser");
  });

  it("still drops identifier fields containing spaces", () => {
    expect(formatStatus({ project: "two words", doing: "ok" })).not.toContain("project=");
  });
});

describe("prose fields", () => {
  it("round-trips doing, step and tool, whose spaces ride as '+'", () => {
    const meta = { project: "p", doing: "answering chad in #x", step: "Running the tests", tool: "bash: npm test" };
    const wire = formatStatus(meta);
    expect(wire).toContain("step=Running+the+tests");
    expect(wire).toContain("tool=bash:+npm+test");
    expect(parseStatus(wire)).toMatchObject(meta);
  });
});

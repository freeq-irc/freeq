import { describe, expect, it } from "vitest";
import { COMMIT_COMMAND, GitProvenance, PR_COMMAND, PR_URL } from "./git-provenance.js";
import type { AgentRuntime } from "./runtime.js";

function fakeRuntime(channels: string[]): { runtime: AgentRuntime; sent: Array<[string, string]> } {
  const sent: Array<[string, string]> = [];
  const runtime = {
    currentProject: "proj",
    config: {
      channels: {},
      projects: { proj: { channels } },
    },
    conn: {
      state: "online",
      meta: { branch: "main" },
      joinedChannels: () => channels,
      send: (ch: string, text: string) => {
        sent.push([ch, text]);
        return true;
      },
    },
  } as unknown as AgentRuntime;
  return { runtime, sent };
}

describe("GitProvenance", () => {
  it("matches commit and PR commands", () => {
    expect(COMMIT_COMMAND.test("git commit -m 'hi'")).toBe(true);
    expect(COMMIT_COMMAND.test("git -C /repo commit -m 'hi'")).toBe(true);
    expect(COMMIT_COMMAND.test("git status")).toBe(false);
    expect(PR_COMMAND.test("gh pr create --fill")).toBe(true);
    expect(PR_COMMAND.test("gh pr list")).toBe(false);
    expect(PR_URL.exec("created https://github.com/org/repo/pull/42\n")?.[0]).toBe(
      "https://github.com/org/repo/pull/42",
    );
  });

  it("posts recent commits and deduplicates by SHA", async () => {
    const { runtime, sent } = fakeRuntime(["#dev"]);
    const nowSec = Math.floor(Date.now() / 1000);
    const prov = new GitProvenance({
      runtime,
      cwd: () => "/repo",
      exec: async (file, args) => {
        if (file === "git" && args[0] === "log") {
          return { stdout: `abcdef1234567890\t${nowSec}\tfix: thing\n` };
        }
        if (file === "git" && args[0] === "symbolic-ref") {
          return { stdout: "feat/x\n" };
        }
        throw new Error("unexpected");
      },
    });
    await prov.onShellCommand("git commit -m 'fix: thing'");
    await prov.onShellCommand("git commit --amend");
    expect(sent).toEqual([["#dev", "committed abcdef1234 on feat/x: fix: thing"]]);
  });

  it("posts PR from stdout when available", async () => {
    const { runtime, sent } = fakeRuntime(["#dev"]);
    const prov = new GitProvenance({
      runtime,
      cwd: () => "/repo",
      exec: async () => {
        throw new Error("should not call gh");
      },
    });
    await prov.onShellCommand("gh pr create --fill", "https://github.com/org/repo/pull/7\n");
    expect(sent).toEqual([["#dev", "opened a pull request: https://github.com/org/repo/pull/7"]]);
  });

  it("falls back to gh pr view with recency check when stdout is absent", async () => {
    const { runtime, sent } = fakeRuntime(["#dev"]);
    const prov = new GitProvenance({
      runtime,
      cwd: () => "/repo",
      exec: async (file, args) => {
        if (file === "gh" && args[0] === "pr" && args[1] === "view") {
          return {
            stdout: JSON.stringify({
              url: "https://github.com/org/repo/pull/99",
              createdAt: new Date(Date.now() - 5_000).toISOString(),
            }),
          };
        }
        throw new Error("unexpected");
      },
    });
    await prov.onShellCommand("gh pr create --fill");
    expect(sent).toEqual([["#dev", "opened a pull request: https://github.com/org/repo/pull/99"]]);
  });

  it("does not fall back to gh pr view when stdout was provided without a PR URL", async () => {
    const { runtime, sent } = fakeRuntime(["#dev"]);
    let called = false;
    const prov = new GitProvenance({
      runtime,
      cwd: () => "/repo",
      exec: async () => {
        called = true;
        return {
          stdout: JSON.stringify({
            url: "https://github.com/org/repo/pull/99",
            createdAt: new Date().toISOString(),
          }),
        };
      },
    });
    await prov.onShellCommand("gh pr create --fill", "pull request create failed: already exists");
    expect(called).toBe(false);
    expect(sent).toEqual([]);
  });

  it("ignores stale PRs from gh pr view", async () => {
    const { runtime, sent } = fakeRuntime(["#dev"]);
    const prov = new GitProvenance({
      runtime,
      cwd: () => "/repo",
      exec: async () => ({
        stdout: JSON.stringify({
          url: "https://github.com/org/repo/pull/1",
          createdAt: new Date(Date.now() - 600_000).toISOString(),
        }),
      }),
    });
    await prov.onShellCommand("gh pr create --fill");
    expect(sent).toEqual([]);
  });
});

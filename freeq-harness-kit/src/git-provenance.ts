/**
 * Git commit and pull-request provenance: a commit the session makes, or a
 * pull request it opens, is posted to the project's channels as a signed line,
 * so who (which agent, acting for which owner) made the change is on the
 * record.
 *
 * Supports both hosts that pass tool stdout (`freeq-cc`) and hosts whose
 * PostToolUse hook does not include stdout (`freeq-agy`), falling back to
 * `gh pr view --json url,createdAt` with a recency check.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";

import { channelsForProject } from "./config.js";
import type { AgentRuntime } from "./runtime.js";

const defaultExec = promisify(execFile);

/** A shell command that makes a commit. */
export const COMMIT_COMMAND = /(^|[;&|]\s*|\s)git\s+(?:-C\s+\S+\s+)?commit\b/;

/** A shell command that opens a pull request. */
export const PR_COMMAND = /(^|[;&|]\s*|\s)gh\s+pr\s+create\b/;

/** A GitHub pull-request URL. */
export const PR_URL = /https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/\d+/;

export type ExecFn = (
  file: string,
  args: string[],
  opts: { cwd: string; timeout: number },
) => Promise<{ stdout: string }>;

export interface GitProvenanceOptions {
  runtime: AgentRuntime;
  cwd(): string;
  /** Told of each provenance line posted, e.g. for a UI feed. */
  sent?(channel: string, text: string): void;
  /** Optional exec override for tests. */
  exec?: ExecFn;
}

export class GitProvenance {
  readonly #o: GitProvenanceOptions;
  readonly #exec: ExecFn;
  #lastCommit: string | undefined;
  #lastPr: string | undefined;

  constructor(opts: GitProvenanceOptions) {
    this.#o = opts;
    this.#exec = opts.exec ?? ((file, args, o) => defaultExec(file, args, o));
  }

  /** The channels a provenance line goes to: this project's. */
  #projectChannels(): string[] {
    const rt = this.#o.runtime;
    const cfg = rt.config;
    if (!cfg || !rt.conn) return [];
    const joined = new Set(rt.conn.joinedChannels().map((c) => c.toLowerCase()));
    return channelsForProject(cfg, rt.currentProject).filter((c) => joined.has(c.toLowerCase()));
  }

  #say(channel: string, text: string): boolean {
    const conn = this.#o.runtime.conn;
    const ok = !!conn && conn.state === "online" && conn.send(channel, text);
    if (ok) this.#o.sent?.(channel, text);
    return ok;
  }

  /** Inspect a completed shell command and post provenance if it committed or opened a PR. */
  async onShellCommand(command: string, stdout?: string): Promise<void> {
    if (COMMIT_COMMAND.test(command)) await this.recordCommit();
    else if (PR_COMMAND.test(command)) await this.recordPullRequest(stdout);
  }

  async recordCommit(): Promise<void> {
    const channels = this.#projectChannels();
    if (!channels.length) return;
    let line: string;
    try {
      const { stdout } = await this.#exec("git", ["log", "-1", "--format=%H%x09%ct%x09%s"], {
        cwd: this.#o.cwd(),
        timeout: 3000,
      });
      line = stdout.trim();
    } catch {
      return;
    }
    const [sha, ct, ...rest] = line.split("\t");
    if (!sha || sha === this.#lastCommit) return;
    // A commit made just now, not an old HEAD after a failed `git commit`.
    if (Math.abs(Date.now() / 1000 - Number(ct)) > 120) return;
    this.#lastCommit = sha;
    // Read the branch now: the one in the presence meta was read at connect,
    // and a session may switch branches (or make a repository's first commit).
    let branch: string | undefined;
    try {
      const { stdout } = await this.#exec("git", ["symbolic-ref", "--short", "-q", "HEAD"], {
        cwd: this.#o.cwd(),
        timeout: 3000,
      });
      branch = stdout.trim() || undefined;
    } catch {
      branch = this.#o.runtime.conn?.meta.branch;
    }
    const text = `committed ${sha.slice(0, 10)}${branch ? ` on ${branch}` : ""}: ${rest.join("\t")}`;
    for (const c of channels) this.#say(c, text);
  }

  async recordPullRequest(stdout?: string): Promise<void> {
    let url = stdout !== undefined ? PR_URL.exec(stdout)?.[0] : undefined;
    if (stdout === undefined) {
      // Hosts whose PostToolUse hook does not supply stdout (e.g. agy) ask
      // `gh` for the current branch's PR and check that it was just created.
      const channels = this.#projectChannels();
      if (!channels.length) return;
      try {
        const res = await this.#exec("gh", ["pr", "view", "--json", "url,createdAt"], {
          cwd: this.#o.cwd(),
          timeout: 3000,
        });
        const parsed = JSON.parse(res.stdout) as { url?: unknown; createdAt?: unknown };
        const candidate = typeof parsed.url === "string" ? PR_URL.exec(parsed.url)?.[0] : undefined;
        const createdMs = typeof parsed.createdAt === "string" ? Date.parse(parsed.createdAt) : NaN;
        if (candidate && Number.isFinite(createdMs) && Math.abs(Date.now() - createdMs) <= 120_000) {
          url = candidate;
        }
      } catch {
        return;
      }
    }
    if (!url || url === this.#lastPr) return;
    this.#lastPr = url;
    for (const c of this.#projectChannels()) this.#say(c, `opened a pull request: ${url}`);
  }
}

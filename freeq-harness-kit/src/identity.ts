/**
 * Installation identity (design doc §7).
 *
 * One owner-bound `did:key` per *pi installation* — not per machine, not per
 * session. Sessions are metadata underneath it (see presence.ts). We reuse
 * bot-kit's persistence (`~/.freeq/bots/<name>/`, 0600 seed + delegation
 * cert) rather than inventing a parallel key store; the installation slug
 * names the bot.
 *
 * Deviation from build spec §3 M1 (flagged in PLAN.md): spec suggested
 * `~/.freeq/pi/identity/`. Behaviour is identical; this reuses
 * `loadOrCreateIdentity` + delegation minting untouched.
 */

import { hostname, userInfo } from "node:os";
import { createHash } from "node:crypto";
import { readdirSync, rmSync, statSync, type Dirent } from "node:fs";
import { basename, join } from "node:path";

/** Prefix for bot-kit state dirs and default nicks. */
export const INSTALL_PREFIX = "pi";

/**
 * Derive a stable, non-identifying installation slug.
 *
 * Hostname and username are hashed rather than embedded: the slug ends up in
 * a public nick, and "chads-macbook" tells a channel more about you than it
 * needs to. Stable across restarts, distinct across machines/accounts.
 */
export function deriveInstallSlug(seed?: string): string {
  const material = seed ?? `${hostname()}\0${userInfo().username}`;
  return createHash("sha256").update(material).digest("hex").slice(0, 8);
}

/** bot-kit state name for an installation slug. */
export function botName(slug: string, prefix = INSTALL_PREFIX): string {
  return `${prefix}-${slug}`;
}

// ── Per-project identities ──────────────────────────────────────────────
//
// One identity per installation was the v0.1 rule, and it made every pi
// window on a machine the same agent. That is wrong for how people actually
// work: a long-running session in a music repo and another in a work repo are
// different participants doing unrelated things, and collapsing them into one
// nick made presence last-writer-wins and every mention answered twice.
//
// The unit is the *project* — the git root, or the directory when there is
// none — not the harness session id. A session id changes on every launch, so
// a per-session identity mints a fresh did:key each time and nobody can trust
// or address it for long. A project identity is stable across restarts, which
// is what makes it worth trusting. Two windows in one project still share it,
// which is correct: they are the same agent working on the same thing, and
// the lock keeps them from both speaking.
//
// Every project identity is still delegated by the same owner, so trust that
// was granted to the person carries to all of them; what differs is the nick
// and the key.
//
// Per-session identities exist as an opt-in (see "Per-session identities"
// below) for people who run several sessions in one project and want each to
// be its own participant. The project stays the default for the reason above.

/**
 * A short, URL-and-nick-safe slug for a project name. Hashed rather than
 * used raw when it does not survive sanitising, so two projects with
 * awkward names cannot collide.
 */
/**
 * How much of a nick the project may occupy.
 *
 * A nick is capped at 30, and it has to carry both who you are and which of
 * your projects this is. 16 leaves 13 for the base, which is enough for
 * `chad-bot` and most names people actually use.
 */
export const SLUG_MAX = 16;

/**
 * A short, stable, readable name for a project.
 *
 * This used to hash anything over 12 characters, which meant `my-new-project`
 * became `278cc566` — stable and unique and completely unreadable, and the
 * first thing a stranger sees of their own agent. Most repository names are
 * longer than 12, so the opaque case was the common one.
 *
 * Now a name that fits is used verbatim, and one that does not is truncated
 * to a readable stem with four hex of the FULL name appended. `some-very-long
 * -project` reads as `some-very--a1b2`: you can tell which project it is, and
 * two projects sharing a prefix still differ, because the hash is taken over
 * the whole name rather than the part that survived truncation.
 */
export function projectSlug(project: string | undefined): string | undefined {
  if (!project) return undefined;
  const clean = project.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  // Nothing usable survived (a name of only punctuation, say): fall back to
  // the hash, since an unreadable name beats no name.
  if (!clean) return createHash("sha256").update(project).digest("hex").slice(0, 8);
  if (clean.length <= SLUG_MAX) return clean;
  const tag = createHash("sha256").update(project).digest("hex").slice(0, 4);
  const stem = clean.slice(0, SLUG_MAX - tag.length - 1).replace(/-+$/, "");
  return `${stem}-${tag}`;
}

/**
 * What `projectSlug` used to return, for finding an identity minted before
 * the change.
 *
 * A slug names a keypair and a registered nick, so changing the function
 * silently orphans an existing agent and mints a new one under a new DID.
 * Callers check here first and keep using the old name if that state exists.
 */
export function legacyProjectSlug(project: string | undefined): string | undefined {
  if (!project) return undefined;
  const clean = project.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  if (clean && clean.length <= 12) return clean;
  return createHash("sha256").update(project).digest("hex").slice(0, 8);
}

/** bot-kit state name for a project identity under an installation. */
export function projectBotName(
  installSlug: string,
  project: string | undefined,
  prefix = INSTALL_PREFIX,
): string {
  const ps = projectSlug(project);
  return ps ? `${prefix}-${installSlug}-${ps}` : botName(installSlug, prefix);
}

/**
 * The state name to actually use, preferring an identity that already exists.
 *
 * `projectSlug` changed, and a slug names a keypair and a registered nick. An
 * agent whose name moved would come back as a stranger: new DID, new nick,
 * every trust entry pointing at the old one. So if state exists under the old
 * name and not the new one, keep the old name. Nobody's agent is renamed by
 * an upgrade; only new projects get the readable form.
 */
export function resolveBotName(
  installSlug: string,
  project: string | undefined,
  exists: (name: string) => boolean,
  prefix = INSTALL_PREFIX,
): string {
  const current = projectBotName(installSlug, project, prefix);
  if (exists(current)) return current;
  const legacy = legacyProjectSlug(project);
  if (legacy) {
    const legacyName = `${prefix}-${installSlug}-${legacy}`;
    if (legacyName !== current && exists(legacyName)) return legacyName;
  }
  return current;
}

/**
 * The nick for a project identity: `<base>-<project>`. Base is whatever the
 * installation was called (`chad-bot`), so `chad-bot-freeq` and
 * `chad-bot-music` are recognisably the same person's agents in different
 * rooms.
 */
export function projectNick(
  base: string,
  project: string | undefined,
  prefix = INSTALL_PREFIX,
): string {
  const ps = projectSlug(project);
  if (!ps) return sanitizeNick(base, 16, prefix);
  // IRC nicks are length-limited; the project is the distinguishing part,
  // so it gets priority over the base when they do not both fit.
  const budget = 30 - 1 - ps.length;
  const head = sanitizeNick(base, 16, prefix).slice(0, Math.max(budget, 4));
  return sanitizeNick(`${head}-${ps}`, 30, prefix);
}

/**
 * The nick an agent registers with when nobody has named it.
 *
 * A base the person chose (`chad-bot`) keeps the `<base>-<project>` form. The
 * generated base, `<prefix>-<8 hex>`, is dropped when there is a project:
 * `cc-6302f17c-freeq` was the name people had to type to mention their own
 * agent, and the hex in it tells nobody anything. `cc-freeq` says the same
 * and can be typed. A collision with someone else's `cc-freeq` is settled by
 * the server's collision policy, and the agent can be renamed.
 *
 * Only the nick changes: the identity's key is named by `resolveBotName`,
 * never by the nick, so the DID everyone trusts stays the same.
 */
export function agentNick(
  base: string | undefined,
  slug: string,
  project: string | undefined,
  prefix = INSTALL_PREFIX,
): string {
  const generated = defaultNick(slug, prefix);
  if (base && base !== generated) return projectNick(base, project, prefix);
  const ps = projectSlug(project);
  return ps ? sanitizeNick(`${prefix}-${ps}`, 30, prefix) : generated;
}

/** The longest nick a rename accepts; what `sanitizeNick` caps a project nick at. */
export const NICK_MAX = 30;

// ── Per-session identities (opt-in) ─────────────────────────────────────
//
// `FREEQ_AGENT_KEY` names a session: the harness sets it to its session id
// when `FREEQ_AGENT_PER_SESSION=1`, or a launcher sets it directly. When it is
// set, the session — not the project — selects the keypair, the connection
// lock and the default nick, so two sessions in one project are two agents.
//
// It selects ONLY those. The project is still the project: presence reports
// the repository name, channels and per-project settings are looked up by it,
// and the session id itself never leaves the machine — only a short hash of
// it does, as the nick's suffix.
//
// Session identities are throwaway by nature, so they live apart from project
// identities, under `<bots root>/sessions/`, and ones unused for
// `SESSION_IDENTITY_TTL_MS` are removed (`pruneSessionIdentities`).

/** Subdirectory of the bots root that holds per-session identities, and nothing else. */
export const SESSIONS_DIR = "sessions";

/** How long an unused per-session identity is kept. */
export const SESSION_IDENTITY_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export interface SessionIdentity {
  /** Names the state directory and the lock: a hash, never the raw session id. */
  key: string;
  /** The short suffix that tells this session's default nick from its siblings'. */
  tag: string;
}

/**
 * The per-session identity `FREEQ_AGENT_KEY` asks for, or undefined when it is
 * unset, in which case the project names the identity as it always has.
 *
 * The literal strings `undefined` and `null` count as unset: they are what a
 * careless `env.X = String(missing)` leaves behind, and treating them as a key
 * would make every such session the same agent.
 */
export function sessionIdentity(env: NodeJS.ProcessEnv = process.env): SessionIdentity | undefined {
  const raw = env.FREEQ_AGENT_KEY?.trim();
  if (!raw || raw === "undefined" || raw === "null") return undefined;
  const key = createHash("sha256").update(raw).digest("hex").slice(0, 12);
  return { key, tag: key.slice(0, 4) };
}

/**
 * The harness's half of the opt-in: with `FREEQ_AGENT_PER_SESSION=1`, key the
 * agent by the harness's own session id. Returns whether a per-session
 * identity is in effect afterwards.
 *
 * A key the launcher already set is kept unless `replace` (for a harness
 * whose process outlives a session, where the key in the environment may be
 * the previous session's). No session id means no key is set, and the agent
 * stays the project's — never a key shared by every session that lacks one.
 */
export function adoptSessionKey(
  env: NodeJS.ProcessEnv,
  sessionId: string | undefined,
  replace = false,
): boolean {
  const id = typeof sessionId === "string" ? sessionId.trim() : "";
  if (env.FREEQ_AGENT_PER_SESSION === "1" && id && (replace || !sessionIdentity(env))) {
    env.FREEQ_AGENT_KEY = id;
  }
  return sessionIdentity(env) !== undefined;
}

/**
 * Coerce a display name (a tab label, a session name) into a nick, or
 * undefined when nothing usable survives. Unlike `/freeq nick`, nobody typed
 * this as a nick, so it is coerced rather than refused.
 */
export function displayNick(raw: string | undefined): string | undefined {
  const nick = (raw ?? "")
    .trim()
    .replace(/[^A-Za-z0-9_-]+/g, "-")
    .replace(/^[^A-Za-z]+/, "")
    .slice(0, NICK_MAX)
    .replace(/-+$/, "");
  return nick && !nickProblem(nick) ? nick : undefined;
}

/**
 * The nick a per-session agent registers with: `FREEQ_AGENT_NICK` when the
 * launcher or the harness named the session, else the project agent's nick
 * with the session's tag appended (`cc-freeq-3fa9`).
 */
export function sessionNick(
  session: SessionIdentity,
  projectAgentNick: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const named = displayNick(env.FREEQ_AGENT_NICK);
  if (named) return named;
  const head = projectAgentNick.slice(0, NICK_MAX - 1 - session.tag.length).replace(/-+$/, "");
  return `${head}-${session.tag}`;
}

/**
 * Remove per-session identities nobody has used for `ttlMs`.
 *
 * `sessionsRoot` must be a directory named `SESSIONS_DIR`: project identities
 * live one level up, and a prune that could be pointed at them would delete
 * keys people trust. Only directories whose name starts with `prefix` (this
 * harness and installation) are considered, `keep` is never removed, and
 * "used" is the newest of the directory's and its key file's mtimes — the
 * runtime touches the directory on every connect.
 *
 * Returns the names removed. Best-effort: a directory that cannot be read or
 * removed is left for next time.
 */
export function pruneSessionIdentities(
  sessionsRoot: string,
  opts: { prefix: string; keep?: string; now?: number; ttlMs?: number },
): string[] {
  if (basename(sessionsRoot) !== SESSIONS_DIR || !opts.prefix) return [];
  const now = opts.now ?? Date.now();
  const ttl = opts.ttlMs ?? SESSION_IDENTITY_TTL_MS;
  let entries: Dirent[];
  try {
    entries = readdirSync(sessionsRoot, { withFileTypes: true });
  } catch {
    return [];
  }
  const removed: string[] = [];
  for (const entry of entries) {
    // isDirectory() is false for a symlink, so a link out of here is never followed.
    if (!entry.isDirectory() || !entry.name.startsWith(opts.prefix) || entry.name === opts.keep) continue;
    const dir = join(sessionsRoot, entry.name);
    try {
      let used = statSync(dir).mtimeMs;
      try {
        used = Math.max(used, statSync(join(dir, "agent.key")).mtimeMs);
      } catch {
        /* no key yet */
      }
      if (now - used <= ttl) continue;
      rmSync(dir, { recursive: true, force: true });
      removed.push(entry.name);
    } catch {
      /* leave it for next time */
    }
  }
  return removed;
}

/**
 * Why `nick` cannot be an agent's name, or undefined when it can. Checked
 * rather than coerced: a person who asked for `my agent` should be told, not
 * handed `my-agent` without a word.
 */
export function nickProblem(nick: string): string | undefined {
  if (!nick) return "a nick cannot be empty";
  if (nick.length > NICK_MAX) return `a nick is at most ${NICK_MAX} characters`;
  if (!/^[A-Za-z[\]{}\\^`|_][A-Za-z0-9[\]{}\\^`|_-]*$/.test(nick)) {
    return "a nick starts with a letter and holds only letters, digits, - and _";
  }
  return undefined;
}

/**
 * Default nick. IRC nicks are length-limited and charset-limited, so keep it
 * short and conservative: `pi-<8 hex>`.
 */
export function defaultNick(slug: string, prefix = INSTALL_PREFIX): string {
  return sanitizeNick(`${prefix}-${slug}`, 16, prefix);
}

/** Coerce a string into something valid as an IRC nick. */
export function sanitizeNick(raw: string, max = 16, fallback = INSTALL_PREFIX): string {
  let s = raw.replace(/[^A-Za-z0-9_\-[\]{}\\^`|]/g, "-").replace(/^[^A-Za-z[\]{}\\^`|]+/, "");
  if (!s) s = fallback;
  return s.slice(0, max);
}

export function isDid(s: string | undefined): s is string {
  return !!s && /^did:[a-z0-9]+:.+/.test(s);
}

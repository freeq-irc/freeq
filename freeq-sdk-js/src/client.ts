/**
 * FreeqClient — event-driven IRC client with AT Protocol identity and E2EE.
 *
 * Usage:
 *   const client = new FreeqClient({ url: 'wss://irc.freeq.at/irc', nick: 'mybot' });
 *   client.on('message', (channel, msg) => console.log(`${msg.from}: ${msg.text}`));
 *   client.connect();
 */

import { EventEmitter } from './events.js';
import { parse, prefixNick, format } from './parser.js';
import { Transport } from './transport.js';
import { refusalOf } from './refusal.js';
import * as signing from './signing.js';
import * as e2ee from './e2ee.js';
import type { ChannelCipher } from './channel-cipher.js';
import { dmPeerKey, isDid } from './address.js';
import { prefetchProfiles } from './profiles.js';
import { recordKeyOf, type DeviceKeyStore, type StoredDeviceKey } from './device-key.js';
import {
  buildDeviceRecord,
  deviceKeyHistory,
  pastKeyLifetime,
  retiredOrExpired,
} from './identity-records.js';
import { KeyLookup, type KeyPair, didKeyAnswer, makeDidResolver } from './key-lookup.js';
import {
  RULING_VERBS,
  type RulingCheck,
  SignatureChecker,
  actVenue,
  type FirstLook,
  firstLook,
  originServerDid,
  rulingAgainst,
  sigTagKid,
  type Line,
  type Signed,
  type Verdict,
} from './verdict.js';
import type {
  IRCMessage, Message, Member, AvSession, AvParticipant,
  FreeqClientOptions, SaslCredentials, Batch, TransportState,
  PinnedMessage, WhoisInfo, HistoryOptions, HistoryBatchInfo, EmitEventOptions,
  HeartbeatHandle, GovernanceSignal, CoordinationEventPayload, ActEventPayload,
  TaskHistory, ChannelAudit, ChannelAuditRow,
} from './types.js';
import { log } from "./log.js";

/**
 * The capability a server advertises to say it verifies the chat signing
 * document (see `signing.ts` for what that document is).
 *
 * A signature is only worth sending to a server that checks it. Against one
 * that doesn't, the signature is stripped and replaced by the server's own
 * — turning a non-repudiable claim into that server's attestation — and the
 * event id we minted is ignored while its tag leaks onward over federation.
 * Gating on the cap makes the client rollout self-coordinating per server: no
 * deploy lockstep, no flag day.
 */
export const SIGNING_CAP = 'freeq.at/msgsig';

/**
 * How long a task event's id is remembered so the same event is not emitted
 * twice.
 *
 * Generous on purpose: the duplicate this exists to swallow is a joiner's
 * JOIN replay followed by the CHATHISTORY it asks for, and a catch-up over a
 * slow link can put minutes between the two sightings of one event.
 */
/**
 * The content behind a piece of evidence: what `act-ctx` points at, and what
 * `act-ctx-h` hashes.
 *
 * The RFC binds `act-ctx` to a content hash, so the helper needs the bytes —
 * a URL nobody fetched has no hash to sign over. Three answers, because there
 * are three real cases: the caller already holds the content, the content is
 * a URL worth fetching, or the reference is one nothing can fetch (a `freeq:`
 * capability URL) and travels as a link alone.
 */
export type Evidence =
  /** Content the caller holds. `reference` is what `act-ctx` carries. */
  | { reference: string; content: Uint8Array }
  /** A URL the helper fetches and hashes; `act-ctx` is the URL itself. A
   *  fetch that fails sends the link with no hash rather than failing the
   *  send or inventing one. */
  | { url: string }
  /** A reference with no fetchable content: link, no hash. */
  | { reference: string };

/**
 * `sha256:` + the lowercase hex digest of `content` — the one spelling
 * `act-ctx-h` is written in, matching the RFC's wire examples.
 *
 * The hash covers the context bytes exactly as they are: no framing, no
 * normalization, nothing about the URL they came from.
 */
async function ctxHash(content: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', content as BufferSource));
  let hex = '';
  for (const byte of digest) hex += byte.toString(16).padStart(2, '0');
  return `sha256:${hex}`;
}

/** What rides as `act-ctx`, and the hash for `act-ctx-h` when there is
 *  content to hash. */
async function resolveEvidence(
  evidence: Evidence,
): Promise<{ reference: string; hash?: string }> {
  if ('content' in evidence) {
    return { reference: evidence.reference, hash: await ctxHash(evidence.content) };
  }
  if ('url' in evidence) {
    try {
      const resp = await fetch(evidence.url);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const body = new Uint8Array(await resp.arrayBuffer());
      return { reference: evidence.url, hash: await ctxHash(body) };
    } catch (e) {
      // A browser meets CORS here more often than not, and a link with no
      // hash is still worth sending.
      log.warn(`evidence not hashed — ${evidence.url} could not be fetched:`, e);
      return { reference: evidence.url };
    }
  }
  return { reference: evidence.reference };
}

/** The five task helpers are kept, and each says once per process that it has
 *  been superseded. A warning, never an error: a bot that still calls them
 *  keeps working, and its author learns what to call instead. */
const DEPRECATION_REPLACEMENT: Record<string, string> = {
  createTask: 'send an act offer with sendAct + actTags',
  updateTask: 'send an act progress step with sendAct + actTags',
  completeTask: 'send an act complete step with sendAct + actTags',
  failTask: 'send an act fail step with sendAct + actTags',
  attachEvidence: 'send an act progress step with sendAct + actTags',
};
const deprecationWarned = new Set<string>();

function warnDeprecated(helper: string): void {
  if (deprecationWarned.has(helper)) return;
  deprecationWarned.add(helper);
  log.warn(`${helper} is deprecated: ${DEPRECATION_REPLACEMENT[helper]}.`);
}

const ACT_EVENT_DEDUPE_MS = 10 * 60_000;

/** How long a ruling waits for its verdict and its check before it goes up
 *  with what it has, once its history batch, if it came in one, has closed. */
export const RULING_WAIT_MS = 15_000;

/**
 * The longest a ruling's check takes as a whole: its task's history when its
 * opener was not seen, then the connected server's key set for its own
 * rulings, or the referee's key list; none of those reads has a time limit
 * of its own. Shorter than `RULING_WAIT_MS`, so a check that runs out does
 * so before the ruling's wait does.
 */
const RULING_CHECK_WAIT_MS = 10_000;

/** Most tasks whose referee a connection keeps. */
const TASK_HOMES_HELD = 4096;

/** A task event's task, verb and, for an opener, the referee it names; null
 *  for a line that is not a task event. An opener carries no `act-id`: its
 *  own event id is the task's. */
function actTask(
  tags: Record<string, string>,
): { taskId: string; verb: string; opens: boolean; home: string | null } | null {
  const fields: Record<string, string> = {};
  for (const [name, value] of Object.entries(tags)) {
    if (signing.isActTag(name)) fields[signing.strippedTagName(name)] = value;
  }
  const eventId = tags[signing.EVENT_ID_TAG] || tags['msgid'] || '';
  if (Object.keys(fields).length === 0 || !eventId) return null;
  const taskId = fields['act-id'] || eventId;
  return {
    taskId,
    verb: fields['act-verb'] || '',
    opens: taskId === eventId,
    home: fields['act-home'] ?? null,
  };
}

/** What a task's opener says about the task's rulings: the referee it names
 *  (`act-home`), and the venue it was posted to, which a server signs its own
 *  events about the task for. A fetched copy that does not name the referee
 *  is kept too, so later rulings on the task read no history: one altered or
 *  untrusted with what its signature covers and when it was checked, to be
 *  checked again from those bytes; one missing from the history for the
 *  connection. Each is its own object, changed in place when checked again.
 *  Twin of the Rust `TaskOpener`. */
interface TaskOpener {
  home: string | null;
  venue: string | null;
  /** A fetched copy whose signature contradicts its key: every ruling on the
   *  task fails, and nothing else it says is read. */
  altered?: boolean;
  /** A fetched copy whose key is one only the connected server vouched for,
   *  the server's own, or found nowhere: the referee cannot be known, and
   *  every ruling on the task is hidden. */
  untrusted?: boolean;
  /** Of an untrusted copy: its key was found nowhere. It waits for the
   *  lookup's ttl only while the lookup remembers that miss. */
  keyNotFound?: boolean;
  /** The task's history the server answered holds no opener: the referee
   *  cannot be known, and the same server asked again gains nothing. */
  missing?: boolean;
  /** When an altered or untrusted copy was last checked, `Date.now()`. */
  since?: number;
  /** What an altered or untrusted copy's signature covers, checked again
   *  once the lookup's ttl has passed since `since`; none for a copy with no
   *  document or signature that can be read, never checked again. */
  signed?: Signed;
}

/** Whether `opener` says who referees its task: a live opener, or a fetched
 *  copy whose signature checked. */
function openerChecked(opener: TaskOpener): boolean {
  return !opener.altered && !opener.untrusted && !opener.missing;
}

/** What judging a ruling comes to inside the SDK: a `RulingCheck`, or
 *  `referee-unknown` when the app cannot know the task's referee, because
 *  its opening post is missing from what it has and could read, is signed
 *  under a key nobody can find or trusted only through the server, or, in
 *  a DM, the pair it would have given is unknown. Such a ruling is hidden
 *  where a failing one is, so only `counts` and `cannot-check` (the referee
 *  known, its site not answering in time) go up. Twin of the Rust
 *  `Judgment`. */
type Judgment = RulingCheck | 'referee-unknown';

/** Whether a ruling is hidden: it fails, or its referee cannot be known. */
function hiddenRuling(judged: Judgment | undefined): boolean {
  return judged === 'fails' || judged === 'referee-unknown';
}

/** What a connection holds about one task's opener: what it says, which
 *  rejects when it could not be learned; `read`, whether that comes from a
 *  copy read from the server (true) or a live opener whose signature
 *  checked (false); `settled`, once `home` has; and, for a read, what gives
 *  up its request. */
interface TaskHome {
  home: Promise<TaskOpener>;
  read: boolean;
  settled: boolean;
  abort?: AbortController;
}

/**
 * The standing a verdict gives an opening post: only a device verdict under
 * a key the connected server cannot fake names a referee, published in the
 * poster's account or the poster's did:key itself; tasks are not chat, so
 * one the server only vouched for, and "signed by the server", which is a
 * chat verdict, leave it untrusted. An invalid, retired or missing
 * signature, or one whose found key cannot check it (as a ruling's
 * unreadable signature), contradicts it; one whose key is not found leaves
 * it untrusted until the key turns up; one still pending is unknown. Twin
 * of the Rust `opener_standing`.
 */
function openerStanding(verdict: Verdict): 'checks' | 'altered' | 'untrusted' | 'key-not-found' | 'unknown' {
  switch (verdict.state) {
    case 'device':
      return verdict.layer === 'published' || verdict.layer === 'did-key' ? 'checks' : 'untrusted';
    case 'server':
      return 'untrusted';
    case 'invalid':
    case 'retired':
    case 'unsigned':
      return 'altered';
    case 'unverifiable':
      return verdict.keySource !== undefined ? 'altered' : 'key-not-found';
    default:
      return 'unknown';
  }
}

/**
 * A task event in a task's history as its signer signed it, rebuilt from
 * its stored document and signature the way a server rebuilds the line
 * (`wire_tags_from_canonical`): its document's fields, and what its
 * signature covers, null when it carries no signature that can be read.
 * Undefined when its document cannot be read. Twin of the Rust
 * `history_act`.
 */
function historyAct(event: {
  canonical?: string | null;
  signature?: string | null;
}): { fields: Record<string, unknown>; signed: Signed | null } | undefined {
  let doc: unknown;
  try {
    doc = JSON.parse(event.canonical ?? '');
  } catch {
    return undefined;
  }
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) return undefined;
  const fields = doc as Record<string, unknown>;
  return { fields, signed: signedIn(event, fields) };
}

/**
 * A ruling in a task's history as its referee signed it (`historyAct`):
 * undefined when the event is no ruling, or its document cannot be read;
 * null when it carries no signature that can be read, which fails on a
 * task that names its referee. Twin of the Rust `history_ruling`.
 */
function historyRuling(event: { canonical?: string; signature?: string | null }): Signed | null | undefined {
  const act = historyAct(event);
  const verb = act?.fields['act-verb'];
  if (act === undefined || typeof verb !== 'string' || !RULING_VERBS.has(verb)) return undefined;
  return act.signed;
}

/** What a stored task event's signature covers, from its document's
 *  `fields`; null when it carries no signature that can be read. */
function signedIn(event: { signature?: string | null }, fields: Record<string, unknown>): Signed | null {
  const field = (name: string) => (typeof fields[name] === 'string' ? (fields[name] as string) : undefined);
  const sigTag = typeof event.signature === 'string' ? event.signature : undefined;
  const kid = sigTag === undefined ? null : sigTagKid(sigTag);
  const [did, venue, id] = [field('from'), field('target'), field('id')];
  if (sigTag === undefined || kid === null || !did || !venue || !id) return null;
  const tags: Record<string, string> = {};
  for (const [name, value] of Object.entries(fields)) {
    if (name === 'target' || name === 'id') continue;
    if (typeof value !== 'string') return null;
    tags[name === 'from' ? '+freeq.at/from' : `+freeq.at/${name}`] = value;
  }
  return { did, kid, sigTag, msgid: id, doc: { kind: 'act', tags, venue, id } };
}

/**
 * A ruling as its referee signed it. A server signs its own events about a
 * DM task for the task's own venue, the pair of the conversation, and sends
 * them to `*`, so the venue rebuilt from the line (the signer and this
 * session) is not what was signed. Such a ruling, signed by the task's
 * referee, is checked under the venue its opener was signed for, when this
 * session is one of that pair, as a server's `venue_for` does. When that
 * venue is not known (the opener was not seen and could not be read, does
 * not say who referees the task, or named no venue), the pair it was signed
 * for is unknown: it is unverifiable, as a line whose venue cannot be built
 * is in `firstLook`. Otherwise it is checked as rebuilt. Twin of the Rust
 * `under_task_venue`.
 */
function underTaskVenue(signed: Signed, opener: TaskOpener | undefined, ownDid: string | undefined): FirstLook {
  if (opener !== undefined && !openerChecked(opener)) opener = undefined;
  const doc = signed.doc;
  if (doc.kind !== 'act' || !doc.venue.startsWith('dm:')) return { kind: 'check', signed };
  // Not the task's referee: checked as rebuilt.
  if (opener !== undefined && opener.home !== signed.did) return { kind: 'check', signed };
  const venue = opener?.venue;
  if (!venue) return { kind: 'unverifiable', kid: signed.kid };
  if (venue.startsWith('dm:') && ownDid !== undefined && venue.slice('dm:'.length).split(',').includes(ownDid)) {
    return { kind: 'check', signed: { ...signed, doc: { ...doc, venue } } };
  }
  return { kind: 'check', signed };
}

/** Whether `origin`'s host is the host in the `did:web:` name `did`. */
function isOwnHostOf(origin: string | null, did: string): boolean {
  if (origin === null || !did.startsWith('did:web:')) return false;
  try {
    return new URL(origin).hostname.toLowerCase() === did.slice('did:web:'.length).toLowerCase();
  } catch {
    return false;
  }
}

/** Whether an opening post's verdict lets it name its task's referee
 *  (`openerStanding`). */
function checksOut(verdict: Verdict): boolean {
  return openerStanding(verdict) === 'checks';
}

/** A promise and what settles it. */
function settler<T>(): { promise: Promise<T>; settle: (value: T) => void } {
  let settle!: (value: T) => void;
  const promise = new Promise<T>((resolve) => {
    settle = resolve;
  });
  return { promise, settle };
}

/**
 * How long a task event waits for the server's word before its companion
 * line is sent anyway.
 *
 * Fail-open on purpose: the line is what clients render as the card, so an
 * accepted step whose line never went out is invisible to everyone — a worse
 * failure than the rare late line beside a step that was refused.
 */
const ACT_ANSWER_WINDOW_MS = 5_000;

/**
 * Backoff for re-sending a guest's own nick after 433 on an automatic
 * reconnect. A guest's nick is their whole identity, and the reconnect can
 * arrive before the server has reaped the previous session holding it —
 * a few seconds of retries outlast that race without stalling the reconnect.
 */
const GUEST_NICK_RESUME_DELAYS_MS = [500, 1000, 2000];

/** Where a guest who was given no channels lands. Not #freeq: that channel
 *  carries a policy on zerosum and the server answers a guest's JOIN with
 *  477, so the one channel a guest is sent to unasked has to be ungated. */
const GUEST_DEFAULT_CHANNEL = '#general';

/** Ceiling on a response, matching `MAX_SASL_RESPONSE_LEN` on the server: a
 *  single line must fit the 8192-byte line limit with `AUTHENTICATE ` and
 *  CRLF. */
const MAX_SASL_RESPONSE_CHARS = 8177;

/** CHATHISTORY subcommands, which sit where a target could and are all legal
 *  nicks. */
const HISTORY_SUBCOMMANDS = new Set([
  'latest', 'before', 'after', 'around', 'between', 'targets',
]);

/** Which parameter of `FAIL CHATHISTORY <code> …` names the target, by code.
 *  Counted from the start of the FAIL parameters, so `CHATHISTORY` is 0 and
 *  the code is 1. Codes not listed have no fixed position and are scanned. */
const HISTORY_FAIL_TARGET_AT: Record<string, number> = {
  message_error: 3,      // <subcommand> <target>
  invalid_target: 2,
  account_required: 2,
};

export class FreeqClient extends EventEmitter {
  private transport: Transport | null = null;
  private _nick = '';
  private _authDid: string | null = null;
  /** Bearer token usable for `/agent/tools/*` HTTP calls. Populated
   *  from the server-emitted `NOTICE * :API-BEARER <session_id>` that
   *  fires immediately after SASL success. Bots use this to call
   *  diagnostic tools as themselves instead of as anonymous. */
  private _apiBearer: string | null = null;
  private _connectionState: TransportState = 'disconnected';
  private _registered = false;
  /** The name the server put in the source of this connection's welcome
   *  (001): the name it signs under as `did:web:<name>`. Null until the
   *  welcome, and again once the connection ends. */
  private _serverName: string | null = null;
  /** Whether this connection has been welcomed (001), with a server name or
   *  without one; cleared where `_serverName` is. A task event waits for it,
   *  not for the name, as the Rust SDK queues it until registration. */
  private _welcomed = false;
  private opts: FreeqClientOptions;

  private ackedCaps = new Set<string>();
  private sasl: SaslCredentials | null = null;
  private skipBrokerRefresh: boolean;
  private guestFallbackCount = 0;
  /** This connection's signing state (session key, kid, DID). Per-instance
   *  on purpose: as a module global, every client in a Node process shared
   *  one key and each connect overwrote the last — all but the last client's
   *  messages then verified as server-signed instead of their own. */
  readonly signing = new signing.SessionSigning();
  /** Session signing key waiting on registration before MSGSIG is sent. */
  private pendingMsgSig: Promise<string | null> | null = null;
  /** A stored device key the account does not have yet, published once
   *  `MSGSIG` is on the wire. */
  private pendingEnrollment: StoredDeviceKey | null = null;
  /** The stored device key this connect presented in MSGSIG; null when it
   *  fell back to a session key. */
  private presentedDeviceKey: CryptoKeyPair | null = null;
  /** Set once a connect has used `freshSignIn`, so a reconnect does not. */
  private freshSignInUsed = false;
  /** Bumped on every new connection, so a publish answered after a
   *  reconnect reports nothing for a connection that is gone. */
  private enrollmentEpoch = 0;
  /** Checks received signatures for this connection, when `keyLookup` is set. */
  private checker: SignatureChecker | null = null;
  /** Lowercase nicks whose pairing came from a message that checked out on
   *  the sender's device. */
  private readonly _verifiedNicks = new Set<string>();
  /** Set when SASL was attempted and 904 was received. Suppresses any
   *  subsequent registration completion as a guest, and blocks outgoing
   *  PRIVMSGs that would silently leak under the guest identity. */
  private _saslFailed = false;
  /** Channels the server has flagged +E. Used to block plaintext sends
   *  when we don't (yet) have the passphrase, so messages don't leak
   *  unencrypted into a channel the rest of the room expects encrypted. */
  private _encryptedChannels = new Set<string>();
  /** App-supplied per-channel ciphers (lowercase channel → cipher). A cipher
   *  is configuration, like `autoJoinChannels`: it survives reconnects, so
   *  the disconnect reset deliberately leaves this map alone. */
  private _channelCiphers = new Map<string, ChannelCipher>();
  /** Current AWAY reason, or null if not away. Re-asserted on
   *  reconnect so the wire and UI states don't diverge after the
   *  server forgets us during the disconnect. */
  private _currentAway: string | null = null;

  private autoJoinChannels: string[] = [];
  private _joinedChannels = new Set<string>();
  /** Accumulates NAMES (353) lines per channel between the start of a NAMES
   *  reply and its 366 terminator, so the full roster can be emitted atomically
   *  as `membersSync`. A key present = a NAMES sequence is in progress; 366
   *  deletes it, so the next reply starts fresh. */
  private _namesAccum = new Map<string, Array<Partial<Member> & { nick: string }>>();

  private backgroundWhois = new Set<string>();
  private echoPlaintextCache = new Map<string, { plaintext: string; ts: number }>();
  private batches = new Map<string, Batch>();
  /** History requests sent per lowercased target, oldest first. The server
   *  answers a target's requests in the order they were asked, so the batch
   *  that closes takes the front of the queue — a single slot would label an
   *  earlier answer with a later request. */
  private historyRequests = new Map<string, Array<HistoryBatchInfo>>();
  /** Server-advertised `draft/multiline` policy (parsed from CAP LS). */
  private multilineMaxBytes = 40000;
  private multilineMaxLines = 100;
  /** Monotonic counter for client-generated BATCH ids. */
  private nextBatchSeq = 0;
  private pendingAwayReason: string | null = null;

  private _avSessions = new Map<string, AvSession>();
  private _activeAvSession: string | null = null;
  /** Session id → MoQ access token (`+freeq.at/av-token` TAGMSG, sent by
   *  the server right after av-start/av-join). Appended to the SFU dial
   *  URL as `?jwt=…`; without it the SFU rejects the connection once the
   *  server enforces tokens (FREEQ_AV_REQUIRE_TOKEN). */
  private _avTokens = new Map<string, string>();

  // ── Internal caches and timer state ───────────────────────────────
  /** Lowercase nick → DID. Populated from numeric 330 (WHOIS) and from
   *  inbound `+freeq.at/account` tags. */
  private _nickToDid = new Map<string, string>();
  /** DID → lowercase nick. Reverse cache for AGENT PAUSE/REVOKE which
   *  take nicks, not DIDs. */
  private _didToNick = new Map<string, string>();
  /** Accumulating WHOIS info per nick. Multiple WHOIS numerics fire
   *  incrementally (311/312/319/330/671/673); we collect until 318
   *  (RPL_ENDOFWHOIS) and resolve the requestWhois() Promise. */
  private _whoisBuffer = new Map<string, Partial<WhoisInfo>>();
  /** Pending requestWhois() Promise resolvers, keyed by lowercase nick. */
  private _pendingWhois = new Map<string, Array<{
    resolve: (info: WhoisInfo) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }>>();
  /** Random-suffix nick collision retry counter. */
  private _nickCollisionRetries = 0;
  /** Set on the first completed registration: a later connection on this
   *  client is a reconnect, not a first connect. */
  private _hadSession = false;
  /** True between sending registration and 001 on the current connection. */
  private _awaitingWelcome = false;
  /** How many times the current connection has re-sent its own nick after
   *  433, and the pending retry's timer. */
  private _nickResumeAttempts = 0;
  private _nickResumeTimer: ReturnType<typeof setTimeout> | null = null;
  /** Background heartbeat loop handle (set by startHeartbeat()). */
  private _agentHeartbeatTimer: ReturnType<typeof setInterval> | null = null;
  /** Recently-seen coordination event IDs (TAGMSG + companion PRIVMSG carry
   *  the same eventId; we fire `coordinationEvent` only once per pair). */
  private _seenCoordinationEvents = new Map<string, number>();
  /** Task event ids already emitted, and when. Longer-lived than the
   *  coordination map because the duplicates it exists to swallow are further
   *  apart: an echo arrives in the same breath, but a joiner gets every event
   *  twice — once in JOIN replay and once in the CHATHISTORY it asks for
   *  next. */
  private _seenActEvents = new Map<string, number>();
  /** Per task, the last task event waiting in line, settled once it has
   *  gone up (`true`) or been dropped (`false`) (`waitInLine`). Per
   *  connection. */
  private actTails = new Map<string, Promise<boolean>>();
  /** Settled when this connection ends: every ruling still waiting is
   *  dropped, for the replay to bring back. */
  private actsEnded = settler<void>();
  /** What each task's opener named as its referee (`act-home`, null when it
   *  names none), and its venue, learned from the opener as it arrives or
   *  read from the task's history, least recently learned first. Per connection, bounded:
   *  a ruling can arrive any time after its opener, and reading the history
   *  for every ruling would be a request per ruling. A read that fails is
   *  not kept. `read` marks a history read, which an opener whose signature
   *  checks replaces. */
  private taskHomes = new Map<string, TaskHome>();

  constructor(opts: FreeqClientOptions) {
    super();
    this.opts = opts;
    this._nick = opts.nick;
    this.sasl = opts.sasl ?? null;
    this.autoJoinChannels = opts.channels ? [...opts.channels] : [];
    this.skipBrokerRefresh = opts.skipInitialBrokerRefresh ?? false;
  }

  // ── Accessors ──

  /** Current IRC nickname. */
  get nick(): string { return this._nick; }

  /** Authenticated AT Protocol DID, or null if guest. */
  get authDid(): string | null { return this._authDid; }

  /** Bearer token for `/agent/tools/*` HTTP calls. Set automatically
   *  on SASL success; null while unauthenticated. Use as
   *  `Authorization: Bearer <client.apiBearer>` to make diagnostic
   *  calls as the same identity the IRC session is bound to. */
  get apiBearer(): string | null { return this._apiBearer; }

  /** Current connection state. */
  get connectionState(): TransportState { return this._connectionState; }

  /** Whether IRC registration is complete (001 received). */
  get registered(): boolean { return this._registered; }
  /** Whether the server refused this connection's sign-in: set before the
   *  refusal's events fire, cleared when a new socket opens. A nick taken
   *  under a `refuse` policy leaves it false. */
  get saslFailed(): boolean { return this._saslFailed; }
  /** The server's own name, from this connection's welcome; null before it. */
  get serverName(): string | null { return this._serverName; }

  /** Set of channels we're currently in (lowercase). */
  get joinedChannels(): ReadonlySet<string> { return this._joinedChannels; }

  /** Active AV sessions. */
  get avSessions(): ReadonlyMap<string, AvSession> { return this._avSessions; }

  /** Active AV session ID we're participating in. */
  get activeAvSession(): string | null { return this._activeAvSession; }

  /** MoQ access token for an AV session (from `+freeq.at/av-token`), or
   *  null if none received yet. Append to the SFU URL as `?jwt=…`. */
  avTokenFor(sessionId: string): string | null {
    return this._avTokens.get(sessionId) ?? null;
  }

  /** Server origin for API calls. */
  get serverOrigin(): string {
    if (this.opts.serverOrigin) return this.opts.serverOrigin;
    try {
      const u = new URL(this.opts.url);
      return `${u.protocol === 'wss:' ? 'https:' : 'http:'}//${u.host}`;
    } catch {
      return '';
    }
  }

  /** Whether this client holds a way to answer a SASL challenge: a
   *  pre-issued token or a signer. One test for every place that asks,
   *  so that none of them can disagree about whether a connection signs in. */
  private get hasSaslCredentials(): boolean {
    return !!(this.sasl?.token || this.sasl?.signer);
  }

  // ── Connection ──

  /** Connect to the IRC server. */
  connect(): void {
    if (this.transport) {
      try { this.transport.disconnect(); } catch { /* ignore */ }
      this.transport = null;
    }
    this._saslFailed = false;
    this.clearNickResume();

    let lineQueue: Promise<void> = Promise.resolve();
    const serializedHandleLine = (line: string) => {
      lineQueue = lineQueue.then(() => this.handleLine(line)).catch((e) =>
        log.error('[freeq-sdk] line handler error:', e)
      );
    };

    this.transport = new Transport({
      url: this.opts.url,
      onLine: serializedHandleLine,
      onStateChange: (s) => this.onTransportStateChange(s),
    });
    this.transport.connect();
  }

  /** Wait for the WebSocket send buffer to drain. Returns when
   *  `bufferedAmount` reaches 0 (or the WS is no longer open), or after
   *  `maxMs` (default 2000ms). Call before `disconnect()` if you need
   *  outbound messages (PRESENCE=offline, QUIT, etc.) to actually reach
   *  the server before the socket closes. */
  async flush(maxMs?: number): Promise<void> {
    await this.transport?.flush(maxMs);
  }

  /** Disconnect from the server. */
  disconnect(): void {
    // A batch still open holds its lines' checks; nothing else would ever
    // start them, and a line left pending is persisted pending by a client
    // that caches the settled verdict.
    this.endOpenBatches();
    this.stopTransport();
    this._nick = '';
    this._authDid = null;
    this._apiBearer = null;
    this._registered = false;
    this._serverName = null;
    this._welcomed = false;
    this._saslFailed = false;
    this.ackedCaps.clear();
    this.sasl = null;
    this._joinedChannels.clear();
    this.backgroundWhois.clear();
    this.echoPlaintextCache.clear();
    this.batches.clear();
    this.historyRequests.clear();
    this._avSessions.clear();
    this._activeAvSession = null;
    this._avTokens.clear();
    this._encryptedChannels.clear();
    this._currentAway = null;
    // Clear internal caches and timer state.
    this._nickToDid.clear();
    this._didToNick.clear();
    this._whoisBuffer.clear();
    // Reject any pending whois Promises so callers don't hang forever.
    for (const [, waiters] of this._pendingWhois) {
      for (const w of waiters) {
        clearTimeout(w.timer);
        w.reject(new Error('disconnect()'));
      }
    }
    this._pendingWhois.clear();
    this._seenCoordinationEvents.clear();
    this._seenActEvents.clear();
    this._nickCollisionRetries = 0;
    this.clearNickResume();
    this._hadSession = false;
    this._awaitingWelcome = false;
    if (this._agentHeartbeatTimer) {
      clearInterval(this._agentHeartbeatTimer);
      this._agentHeartbeatTimer = null;
    }
    this.signing.resetSigning();
    this.pendingEnrollment = null;
    // Whatever was waiting for a registration on this connection is not
    // getting one. The next session arms the gate again.
    this.msgSigRegistered();
    this._connectionState = 'disconnected';
  }

  /** Force an immediate reconnect. */
  reconnect(): void {
    if (!this.opts.url || !this.opts.nick) return;
    this.stopTransport();
    const channels = [...this._joinedChannels];
    this.autoJoinChannels = channels;
    this._nick = this.opts.nick;
    this.connect();
  }

  /** Set SASL credentials (call before connect, or before reconnect). */
  setSaslCredentials(creds: SaslCredentials): void {
    this.sasl = creds;
    if (creds.token) this.skipBrokerRefresh = true;
  }

  // ── Sending ──

  /**
   * Send a message to a channel or user. Multi-line text routes by
   * negotiated cap:
   * - `draft/multiline` acked AND text contains `\n` → BATCH (one
   *   chunk per logical line).
   * - Otherwise → single PRIVMSG with `\n` escaped as `\\n` and a
   *   `+freeq.at/multiline` tag. The SDK normalizes both forms on
   *   receive so consumers always see real `\n`.
   *
   * The `multiline` param is accepted but unused; routing keys on `\n`
   * in the text and the negotiated cap.
   */
  sendMessage(target: string, text: string, multiline = false): void {
    void multiline;
    this.sendMessageInternal(target, text, {});
  }

  /**
   * Multi-line send with two affordances `sendMessage` doesn't have:
   *
   * - **Array input** — pass `['line1', 'line2', ...]` directly.
   *   Equivalent to `sendMessage(target, body.join('\n'))`.
   * - **Opener tags** — pass arbitrary tags via `options.tags` to ride
   *   on the BATCH opener (e.g. commit-reveal payloads). For common
   *   tags use the dedicated methods: `sendReply` (+reply), `sendEdit`
   *   (+draft/edit), `sendTagged` (arbitrary single-PRIVMSG tags).
   *
   * For plain multi-line text without custom opener tags, `sendMessage`
   * is equivalent and simpler — it auto-detects `\n` and routes to a
   * `draft/multiline` BATCH (when the cap is acked) or the legacy
   * single-PRIVMSG path otherwise.
   *
   * Returns `null` — the BATCH frames are emitted asynchronously
   * after the assembled body is signed, so the id isn't synchronously
   * available.
   */
  sendMultiline(
    target: string,
    body: string | string[],
    options: { tags?: Record<string, string> } = {},
  ): string | null {
    const text = Array.isArray(body) ? body.join('\n') : body;
    return this.sendMessageInternal(target, text, options.tags ?? {});
  }

  /**
   * Shared implementation behind `sendMessage` / `sendMultiline` /
   * `sendReply` / `sendEdit`. Picks the wire shape based on whether
   * the text has line breaks, whether the channel is E2EE, and
   * whether the server acked `draft/multiline`.
   *
   * Returns the BATCH id if a multiline BATCH was used, or `null` if
   * a single PRIVMSG (with or without `+freeq.at/multiline`) was used.
   */
  private sendMessageInternal(
    target: string,
    text: string,
    extraOpenerTags: Record<string, string>,
  ): string | null {
    const isChannel = target.startsWith('#') || target.startsWith('&');

    // Wire target for a DM: the peer's DID when addressing-grade known, else
    // the nick unchanged (strict — routing must not ride a display binding).
    // `target` stays the caller's input for E2EE peer resolution; `bufKey`
    // is where the local echo files — resolved loosely (dmKey) so a send to
    // an offline peer's nick still lands in the DID-keyed thread.
    const wireTarget = this.wireTargetFor(target);
    const bufKey = isChannel ? target : this.dmKey(target);

    // An app-supplied cipher (instant rooms: `makeGroupCipher`) wins over
    // the built-in ENC1 passphrase key when both are set — it is the more
    // explicit configuration.
    const cipher = isChannel ? this.getChannelCipher(target) : null;

    // +E channels require the `+encrypted` tag on every PRIVMSG —
    // refuse rather than leak plaintext into a room the rest of the
    // members expect encrypted. A cipher satisfies the requirement.
    if (
      isChannel &&
      this._encryptedChannels.has(target.toLowerCase()) &&
      !cipher &&
      !e2ee.hasChannelKey(target)
    ) {
      this.emit(
        'systemMessage',
        target,
        `Cannot send to ${target}: channel is encrypted (+E) and you have no key set. Use the channel passphrase to enable encryption first.`,
      );
      return null;
    }

    const hasNewline = text.includes('\n');
    const multilineCap =
      this.ackedCaps.has('draft/multiline') && this.ackedCaps.has('batch');
    const perChunkBudget = this.perChunkByteBudget();

    // DMs are deliberately NOT auto-encrypted. The per-message-key scheme
    // makes history readable only on the one device that held the session,
    // and no multi-device or durable-history model exists around it yet —
    // so DMs go signed-plaintext until one does. Inbound decryption stays
    // wired so anything already encrypted still reads where it can.
    const willEncrypt = !!cipher || e2ee.hasChannelKey(target);

    // ── E2EE path ──
    if (willEncrypt) {
      const remoteDid = !isChannel ? this.remoteDidFor(target) : null;
      const encryptFn = cipher
        ? () => cipher.encrypt(text).catch(() => null)
        : isChannel
          ? () => e2ee.encryptChannel(target, text)
          : () => e2ee.encryptMessage(remoteDid!, text, this.serverOrigin);

      encryptFn().then(async (encrypted) => {
        if (!encrypted) {
          if (cipher) {
            // A cipher was configured for this channel and could not
            // encrypt (no key yet, or the key store threw). Never fall
            // back to plaintext into a room whose members expect
            // ciphertext — say why, and drop the send.
            this.emit(
              'systemMessage',
              target,
              `Cannot send to ${target}: the channel cipher could not encrypt this message (no key available).`,
            );
            return;
          }
          // Encryption failed — fall back to signed plaintext
          this.sendLegacyPlaintext(wireTarget, text, extraOpenerTags);
          return;
        }
        this.cacheEchoPlaintext(encrypted, text);
        if (encrypted.length + 200 <= perChunkBudget || !multilineCap) {
          // Fits in one line, or we can't multiline anyway → one PRIVMSG.
          // Signed like any other message: the document hashes the WIRE body,
          // so under encryption it covers the ciphertext — the same bytes the
          // server stores and every federated receiver holds. Nothing about
          // the canonical changes, and nobody has to see the plaintext to
          // check who sent it.
          const tags: Record<string, string> = {
            '+encrypted': '',
            ...extraOpenerTags,
          };
          await this.signedPrivmsg(wireTarget, encrypted, tags);
        } else {
          // Ciphertext too big → chunk across a multiline BATCH with
          // concat=true. Receiver concatenates fragments and decrypts once.
          const chunks = this.chunkMultilineBody(encrypted, perChunkBudget, true);
          if (chunks.length > this.multilineMaxLines) {
            this.emit(
              'systemMessage',
              wireTarget,
              `Message too large to send: ciphertext exceeds server multiline limit (${this.multilineMaxLines} lines).`,
            );
            return;
          }
          // The signature rides the opener and covers the ASSEMBLED
          // ciphertext, which is what the server reassembles and verifies —
          // per-chunk signatures would cover bytes no receiver ever holds.
          await this.enqueueSend(async () => {
            const sigTags = await this.signatureTags(
              wireTarget,
              this.assembleMultiline(chunks),
              extraOpenerTags,
            );
            this.emitMultilineBatch(
              wireTarget,
              chunks,
              { ...extraOpenerTags, ...sigTags },
              { '+encrypted': '' },
            );
          });
        }
      });
      this.maybeLocalEcho(bufKey, text, willEncrypt, extraOpenerTags);
      return null; // Async; can't return batch id meaningfully here
    }

    // ── Non-E2EE path ──
    // Route to a multiline BATCH when the text has newlines OR is simply too
    // big for one PRIVMSG. Length alone must trigger it — a long single-line
    // message (no `\n`) would otherwise hit the legacy path and truncate at the
    // wire cap. chunkMultilineBody length-splits a long line into concat chunks
    // regardless, so this just widens the entry condition.
    const overBudget = new TextEncoder().encode(text).length > perChunkBudget;
    if (multilineCap && (hasNewline || overBudget)) {
      const chunks = this.chunkMultilineBody(text, perChunkBudget, false);
      // A paste larger than one batch (server-advertised max-lines /
      // max-bytes) is sent as SEVERAL batches — several logical messages
      // — rather than collapsed into one oversized legacy line. That
      // legacy fallback was the RFC-paste bug: a ~130-line doc exceeded
      // max-lines=100, fell back to a single escaped line, and got
      // silently truncated at the server's 8 KB wire cap. Splitting is
      // the intended completion of the multiline feature, not a fallback.
      for (const group of this.groupChunksIntoBatches(chunks)) {
        // Sign each group's ASSEMBLED body and ride the sig on that
        // batch's opener. The server verifies sigs over the assembled
        // body (multiline dispatch calls handle_privmsg with the joined
        // text) and reads `+freeq.at/sig` from the opener tags. Per-batch
        // signing keeps each emitted message independently verifiable.
        const body = this.assembleMultiline(group);
        void this.enqueueSend(async () => {
          const sigTags = await this.signatureTags(wireTarget, body, extraOpenerTags);
          this.emitMultilineBatch(wireTarget, group, { ...extraOpenerTags, ...sigTags });
        });
        this.maybeLocalEcho(bufKey, body, willEncrypt, extraOpenerTags);
      }
      // Async signing — batch id isn't synchronously available.
      return null;
    }

    // Fits in one PRIVMSG (or no multiline cap) → single PRIVMSG. Legacy path
    // preserves \n escaping + +freeq.at/multiline for receivers that decode it.
    this.sendLegacyPlaintext(wireTarget, text, extraOpenerTags);
    this.maybeLocalEcho(bufKey, text, willEncrypt, extraOpenerTags);
    return null;
  }

  /**
   * Single-PRIVMSG fallback: escapes `\n` as `\\n` and sets
   * `+freeq.at/multiline` when the text has line breaks, so older
   * receivers that decode that tag still render correctly. Used when
   * the multiline cap isn't acked.
   */
  private sendLegacyPlaintext(
    target: string,
    text: string,
    extraTags: Record<string, string>,
  ): void {
    const hasNewline = text.includes('\n');
    const wireText = hasNewline ? text.replace(/\n/g, '\\n') : text;
    const tags: Record<string, string> = { ...extraTags };
    if (hasNewline) tags['+freeq.at/multiline'] = '';
    this.signedPrivmsg(target, wireText, tags);
  }

  /**
   * Emit local echo if `echo-message` wasn't acked, so the sender's UI
   * still sees its own outbound message immediately. Carries the opener
   * tags, so the sender's copy of a markdown, reply or edit renders as
   * what it is rather than as a plain message.
   */
  private maybeLocalEcho(
    target: string,
    text: string,
    willEncrypt: boolean,
    tags: Record<string, string> = {},
  ): void {
    if (this.ackedCaps.has('echo-message')) return;
    const msg: Message = {
      id: crypto.randomUUID(),
      from: this._nick,
      text,
      timestamp: new Date(),
      tags: { ...tags },
      isSelf: true,
      encrypted: willEncrypt,
    };
    this.emit('message', target, msg);
  }

  /**
   * Per-PRIVMSG-chunk byte budget. Caps below the SDK's own
   * `LINE_SIZE_WARN_THRESHOLD` (7000) so chunked sends don't trigger
   * an oversize warning. Reserve ~600 bytes for worst-case opener
   * metadata; the rest is body content. The server-advertised
   * `max-bytes` is the TOTAL across all chunks, not per-chunk, so it
   * doesn't override this budget directly.
   */
  private perChunkByteBudget(): number {
    return 6400;
  }

  /** Send a reply to a specific message. Multi-line replies use the same
   *  wire shape as `sendMessage`. `options.tags` ride the PRIVMSG next to
   *  `+reply`, so a reply can declare its own content type (e.g.
   *  `+freeq.at/mime`). The legacy positional `multiline` boolean is still
   *  accepted and ignored. */
  sendReply(
    target: string,
    replyToMsgId: string,
    text: string,
    options: boolean | { tags?: Record<string, string> } = false,
  ): void {
    const extraTags = typeof options === 'object' ? (options.tags ?? {}) : {};
    this.sendMessageInternal(target, text, {
      ...extraTags,
      '+reply': replyToMsgId,
    });
  }

  /** Edit a message. Multi-line edits use the same wire shape as
   *  `sendMessage`. `options.tags` ride the single PRIVMSG or the BATCH
   *  opener next to `+draft/edit`, so an edit can restate the original's
   *  content tags (e.g. `+freeq.at/mime`). The legacy positional
   *  `multiline` boolean is still accepted and ignored. */
  sendEdit(
    target: string,
    originalMsgId: string,
    newText: string,
    options: boolean | { tags?: Record<string, string> } = false,
  ): void {
    const extraTags = typeof options === 'object' ? (options.tags ?? {}) : {};
    this.sendMessageInternal(target, newText, {
      ...extraTags,
      '+draft/edit': originalMsgId,
    });
  }

  /** Send a message with Markdown formatting. */
  sendMarkdown(target: string, text: string): void {
    this.sendMessageInternal(target, text, {
      '+freeq.at/mime': 'text/markdown',
    });
  }

  /**
   * Send an action — what `/me` writes. The body carries the CTCP ACTION
   * framing every receiver reads it by, and the framing is inside what the
   * signature covers: an action asserts something under a user's name just as
   * a sentence does, and stripping the framing in flight would change what
   * was said.
   */
  sendAction(target: string, text: string): void {
    const isChannel = target.startsWith('#') || target.startsWith('&');
    this.signedPrivmsg(this.wireTargetFor(target), `\x01ACTION ${text}\x01`);

    if (!this.ackedCaps.has('echo-message')) {
      this.emit('message', isChannel ? target : this.dmKey(target), {
        id: crypto.randomUUID(),
        from: this._nick,
        text,
        timestamp: new Date(),
        tags: {},
        isSelf: true,
        isAction: true,
      });
    }
  }

  /**
   * Delete a message.
   *
   * The mutation is addressed like a message is: in a DM, the peer's DID when
   * we know it. The signer derives the venue from the target it is handed, so
   * a mutation left on a bare nick could not be signed at all — while the DID
   * needed to sign it sat in the map the whole time.
   */
  sendDelete(target: string, msgId: string): void {
    this.emit('messageDeleted', target, msgId);
    this.signedMutation('delete', this.wireTargetFor(target), { '+draft/delete': msgId }, msgId);
  }

  /** React to a message with an emoji. */
  sendReaction(target: string, emoji: string, msgId?: string): void {
    const tags: Record<string, string> = { '+react': emoji };
    if (msgId) tags['+reply'] = msgId;
    this.signedMutation('react', this.wireTargetFor(target), tags, msgId, emoji);

    if (msgId) {
      this.emit('reactionAdded', target, msgId, emoji, this._nick);
    }
  }

  /** Remove our previous reaction to a message. */
  sendUnreact(target: string, emoji: string, msgId: string): void {
    const tags: Record<string, string> = {
      '+freeq.at/unreact': emoji,
      '+reply': msgId,
    };
    this.signedMutation('unreact', this.wireTargetFor(target), tags, msgId, emoji);
    this.emit('reactionRemoved', target, msgId, emoji, this._nick);
  }

  // ── Channel management ──

  /** Join a channel. */
  join(channel: string, key?: string): void {
    this.raw(key ? `JOIN ${channel} ${key}` : `JOIN ${channel}`);
  }

  // ── Channel ciphers ──

  /**
   * Install (or with `null`, remove) an app-owned cipher for a channel.
   * While set, `say()` encrypts through it and tags `+encrypted`, the `+E`
   * refusal is satisfied, and inbound ciphertext it recognises is decrypted
   * before `message`/`historyBatch` fire. Survives reconnects.
   */
  setChannelCipher(channel: string, cipher: ChannelCipher | null): void {
    const key = channel.toLowerCase();
    if (cipher) this._channelCiphers.set(key, cipher);
    else this._channelCiphers.delete(key);
  }

  /** The cipher installed for a channel, or null. */
  getChannelCipher(channel: string): ChannelCipher | null {
    return this._channelCiphers.get(channel.toLowerCase()) ?? null;
  }

  /**
   * Decrypt an inbound channel body through the installed cipher.
   * Returns `undefined` when no cipher claims the body (caller continues
   * down the ENC1/plaintext branches), `null` when the cipher claimed it
   * but could not open it, else the plaintext. A throwing cipher counts
   * as "could not open" — one bad line must not break dispatch.
   */
  private async decryptViaChannelCipher(
    channel: string,
    wire: string,
  ): Promise<string | null | undefined> {
    const cipher = this.getChannelCipher(channel);
    if (!cipher) return undefined;
    let claims = false;
    try { claims = cipher.isCiphertext(wire); } catch { claims = false; }
    if (!claims) return undefined;
    try {
      return await cipher.decrypt(wire);
    } catch {
      return null;
    }
  }

  /** Leave a channel. */
  part(channel: string): void {
    this.raw(`PART ${channel}`);
    this._joinedChannels.delete(channel.toLowerCase());
  }

  /** Set a channel's topic. */
  setTopic(channel: string, topic: string): void {
    this.raw(`TOPIC ${channel} :${topic}`);
  }

  /** Set a channel or user mode. */
  setMode(channel: string, mode: string, arg?: string): void {
    this.raw(arg ? `MODE ${channel} ${mode} ${arg}` : `MODE ${channel} ${mode}`);
  }

  /** Kick a user from a channel. */
  kick(channel: string, nick: string, reason?: string): void {
    this.raw(`KICK ${channel} ${nick} :${reason || 'kicked'}`);
  }

  /** Invite a user to a channel. */
  invite(channel: string, nick: string): void {
    this.raw(`INVITE ${nick} ${channel}`);
  }

  /** Set or clear away status. */
  setAway(reason?: string): void {
    this.pendingAwayReason = reason || null;
    this._currentAway = reason || null;
    this.raw(reason ? `AWAY :${reason}` : 'AWAY');
  }

  /**
   * Set the cross-device read marker for `target` (IRCv3 `draft/read-marker`).
   *
   * `timestamp` must be ISO 8601 with millisecond precision and a `Z` suffix,
   * exactly as in the `server-time` extension (`YYYY-MM-DDThh:mm:ss.sssZ`).
   * The server only ever moves the marker forward: a stale timestamp is
   * ignored and the server replies with the current (newer) value. Either way
   * the reply arrives via the `readMarker` event, and — for DID-authenticated
   * sessions — the update is pushed to your other connected devices.
   */
  markRead(target: string, timestamp: string): void {
    this.raw(`MARKREAD ${target} timestamp=${timestamp}`);
  }

  /**
   * Query the current read marker for `target`. The answer arrives via the
   * `readMarker` event with `timestamp = null` when no marker has been set.
   */
  getReadMarker(target: string): void {
    this.raw(`MARKREAD ${target}`);
  }

  /** Fire a WHOIS and resolve with parsed info when 318 (RPL_ENDOFWHOIS)
   *  arrives. Renamed from `whois()` — that name remains as a deprecated
   *  alias for one release. */
  requestWhois(nick: string, opts: { timeoutMs?: number } = {}): Promise<WhoisInfo> {
    const lc = nick.toLowerCase();
    const timeoutMs = opts.timeoutMs ?? 5000;
    return new Promise<WhoisInfo>((resolve, reject) => {
      const timer = setTimeout(() => {
        // Remove this waiter from the queue.
        const queue = this._pendingWhois.get(lc) ?? [];
        const idx = queue.findIndex((w) => w.timer === timer);
        if (idx >= 0) queue.splice(idx, 1);
        if (queue.length === 0) this._pendingWhois.delete(lc);
        else this._pendingWhois.set(lc, queue);
        reject(new Error(`requestWhois('${nick}') timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      const queue = this._pendingWhois.get(lc) ?? [];
      queue.push({ resolve, reject, timer });
      this._pendingWhois.set(lc, queue);
      // Fire WHOIS lazily — multiple concurrent waiters share one request.
      if (queue.length === 1) {
        this.raw(`WHOIS ${nick}`);
      }
    });
  }

  /** @deprecated Use `requestWhois(nick)` (returns `Promise<WhoisInfo>`).
   *  Kept for one release; calling this still fires the `whois` event
   *  on each numeric, same as before. */
  whois(nick: string): void {
    this.raw(`WHOIS ${nick}`);
  }

  /** Request chat history for a target (channel or DM partner).
   *
   *  `opts.mode` selects:
   *    - 'latest' — most recent N messages
   *    - 'before' — N messages before the anchor
   *    - 'after'  — N messages after the anchor
   *    - 'around' — N messages surrounding the anchor, split across it
   *
   *  'before', 'after' and 'around' need an anchor: `opts.msgid` or
   *  `opts.timestamp`.
   *  A msgid is preferred when both are given — it names one stored row,
   *  where a timestamp is second-resolution and cannot separate messages
   *  sent in the same second.
   */
  requestHistory(opts: HistoryOptions): void;
  /** @deprecated Use the `HistoryOptions` form. The two-arg form is kept
   *  for backwards compatibility with freeq-app. */
  requestHistory(channel: string, before?: string): void;
  requestHistory(channelOrOpts: string | HistoryOptions, before?: string): void {
    const count = 50;
    let opts: HistoryOptions;
    if (typeof channelOrOpts === 'string') {
      // Legacy positional form: (channel, before?). `before` is treated
      // as a timestamp marker for CHATHISTORY BEFORE (existing behavior).
      if (before) {
        this.noteHistoryRequest(channelOrOpts, 'before', count);
        this.raw(`CHATHISTORY BEFORE ${channelOrOpts} timestamp=${before} ${count}`);
      } else {
        this.noteHistoryRequest(channelOrOpts, 'latest', count);
        this.raw(`CHATHISTORY LATEST ${channelOrOpts} * ${count}`);
      }
      return;
    }
    opts = channelOrOpts;
    const c = opts.count ?? count;
    const marker = opts.msgid
      ? `msgid=${opts.msgid}`
      : opts.timestamp
        ? `timestamp=${opts.timestamp}`
        : null;
    switch (opts.mode) {
      case 'latest':
        this.noteHistoryRequest(opts.target, 'latest', c);
        this.raw(`CHATHISTORY LATEST ${opts.target} * ${c}`);
        break;
      case 'before':
        if (!marker) throw new Error("requestHistory mode='before' requires opts.msgid or opts.timestamp");
        this.noteHistoryRequest(opts.target, 'before', c);
        this.raw(`CHATHISTORY BEFORE ${opts.target} ${marker} ${c}`);
        break;
      case 'after':
        if (!marker) throw new Error("requestHistory mode='after' requires opts.msgid or opts.timestamp");
        this.noteHistoryRequest(opts.target, 'after', c);
        this.raw(`CHATHISTORY AFTER ${opts.target} ${marker} ${c}`);
        break;
      case 'around':
        if (!marker) throw new Error("requestHistory mode='around' requires opts.msgid or opts.timestamp");
        this.noteHistoryRequest(opts.target, 'around', c);
        this.raw(`CHATHISTORY AROUND ${opts.target} ${marker} ${c}`);
        break;
    }
  }

  /** Remember what was asked for, keyed by the target as it goes on the
   *  wire — which is the target the server echoes on the answering batch. */
  private noteHistoryRequest(target: string, mode: HistoryBatchInfo['mode'], count: number): void {
    const key = target.toLowerCase();
    const queue = this.historyRequests.get(key) ?? [];
    queue.push({ mode, count });
    this.historyRequests.set(key, queue);
  }

  /** Drop the oldest pending request for whichever target a refused
   *  CHATHISTORY names.
   *
   *  The parameter holding the target sits in a different position per error
   *  code, so rather than parse by code this matches the remaining
   *  parameters against the targets that have a request outstanding. A FAIL
   *  naming none of them is not about a request this client is waiting on.
   *
   *  For the codes whose shape is known the target is read from its own
   *  position and nowhere else, so a refusal about one target cannot drain a
   *  DM whose peer happens to be nicked `before` — the subcommand sits where
   *  a target could and every subcommand is a legal nick. Codes with no known
   *  shape fall back to scanning, skipping the words that can only be
   *  subcommands. */
  private dropRefusedHistoryRequest(params: string[]): void {
    const at = HISTORY_FAIL_TARGET_AT[(params[1] ?? '').toLowerCase()];
    const candidates = at !== undefined
      ? [params[at]]
      : params.slice(2).filter((p) => !HISTORY_SUBCOMMANDS.has(p.toLowerCase()));
    for (const candidate of candidates) {
      const key = (candidate ?? '').toLowerCase();
      if (this.historyRequests.has(key)) {
        this.takeHistoryRequest(key);
        return;
      }
    }
  }

  /** Count one row of a history page against the batch `batchId` names: a
   *  line directly in it, or a multiline batch opened inside it. Chunks of a
   *  multiline batch name that batch and are not counted. */
  private countHistoryRow(batchId: string | undefined): void {
    const batch = batchId ? this.batches.get(batchId) : undefined;
    if (batch && batch.type !== 'draft/multiline') batch.rows = (batch.rows ?? 0) + 1;
  }

  /** What the closing batch for `target` answers, consuming it. */
  private takeHistoryRequest(target: string): HistoryBatchInfo | undefined {
    const key = target.toLowerCase();
    const queue = this.historyRequests.get(key);
    const info = queue?.shift();
    if (queue && queue.length === 0) this.historyRequests.delete(key);
    return info;
  }

  /** Request CHATHISTORY TARGETS — list of recent conversation targets
   *  (channels + DM partners with recent activity).
   *  Each result fires `historyTarget(target, timestamp?)`. */
  requestHistoryTargets(limit = 50): void {
    this.raw(`CHATHISTORY TARGETS * * ${limit}`);
  }

  /** @deprecated Use `requestHistoryTargets(limit)`. CHATHISTORY TARGETS
   *  returns channels too, not just DMs; the original name was misleading.
   *  Kept for one release. */
  requestDmTargets(limit = 50): void {
    this.raw(`CHATHISTORY TARGETS * * ${limit}`);
  }

  /** Pin a message. */
  pin(channel: string, msgid: string): void {
    this.raw(`PIN ${channel} ${msgid}`);
  }

  /** Unpin a message. */
  unpin(channel: string, msgid: string): void {
    this.raw(`UNPIN ${channel} ${msgid}`);
  }

  /** Send a raw IRC command. */
  raw(line: string): void {
    // Defense in depth against the silent-guest-fallback bug: if SASL
    // was attempted and failed on this socket, refuse to write anything
    // that could leak under the guest identity the server would have
    // assigned. The transport is normally already torn down by the 904
    // handler, but a queued send during the close window is still
    // possible.
    if (this._saslFailed) return;
    this.transport?.send(line);
  }

  /** Set a channel encryption passphrase (ENC1). */
  async setChannelEncryption(channel: string, passphrase: string): Promise<void> {
    await e2ee.setChannelKey(channel, passphrase);
  }

  /** Remove channel encryption. */
  removeChannelEncryption(channel: string): void {
    e2ee.removeChannelKey(channel);
  }

  /** Initialize E2EE for DMs (called automatically after SASL success). */
  async initializeE2EE(did: string): Promise<void> {
    await e2ee.initialize(did, this.serverOrigin, { signingKey: this.opts.identitySigningKey });
  }

  /** Get the E2EE safety number for a DM partner. */
  async getSafetyNumber(remoteDid: string): Promise<string | null> {
    return e2ee.getSafetyNumber(remoteDid);
  }

  /** Fetch pinned messages for a channel via REST API.
   *  Returns the fetched pins; also fires the `pins` event for any
   *  subscribers. Returns an empty array on failure. */
  async fetchPins(channel: string): Promise<PinnedMessage[]> {
    try {
      const name = channel.startsWith('#') ? channel.slice(1) : channel;
      const resp = await fetch(`${this.serverOrigin}/api/v1/channels/${encodeURIComponent(name)}/pins`);
      if (resp.ok) {
        const data = await resp.json();
        const pins: PinnedMessage[] = data.pins || [];
        this.emit('pins', channel, pins);
        return pins;
      }
    } catch { /* ignore */ }
    return [];
  }

  // ── Internals ──

  /** Whether a 433 should be answered by asking for the same nick again:
   *  a guest registering on a reconnect, with retries left and none in
   *  flight. A collision on a first connect is someone else's nick. */
  private shouldResumeNick(): boolean {
    return this._hadSession
      && this._awaitingWelcome
      && !this.sasl?.did
      && this._nickResumeTimer === null
      && this._nickResumeAttempts < GUEST_NICK_RESUME_DELAYS_MS.length;
  }

  private clearNickResume(): void {
    if (this._nickResumeTimer) {
      clearTimeout(this._nickResumeTimer);
      this._nickResumeTimer = null;
    }
    this._nickResumeAttempts = 0;
  }

  /**
   * A reconnect could not re-establish the authenticated identity *before any
   * SASL attempt* — the broker session refresh timed out or failed and we have
   * no usable token to fall back on. The user intended to be logged in
   * (`sasl.did` is set), so we MUST NOT silently complete registration as a
   * guest: that would rename us to GuestNNNNN, leave the app's stale `authDid`
   * in place (verified badge next to a Guest nick), and let PRIVMSGs leak under
   * the guest identity.
   *
   * The same teardown as a final sign-in refusal, which ends here too (a
   * `FAIL AUTHENTICATE` or `FAIL *` with a final code, or a 904 with no such
   * line before it): mark `_saslFailed` so any in-flight 001 is suppressed
   * and outgoing PRIVMSGs are blocked, drop the identity and the bearer,
   * notify the app (so its store clears `authDid` and shows the reason), and
   * tear the socket down without reconnecting. `sasl` is kept, so a later
   * connect() on this client signs in again and is never a guest.
   */
  private failSignIn(reason: string): void {
    this._authDid = null;
    this._apiBearer = null;
    this._saslFailed = true;
    this.emit('authError', reason);
    this.emit('authenticated', '', reason);
    this.stopTransport();
  }

  /** End this connection on purpose. `Transport.disconnect()` sends QUIT,
   *  closes without reconnecting and reports the drop through
   *  `onTransportStateChange`; that is the only report, so callers add none. */
  private stopTransport(): void {
    this.transport?.disconnect();
    this.transport = null;
  }

  private onTransportStateChange(state: TransportState): void {
    const prev = this._connectionState;
    this._connectionState = state;
    this.emit('connectionStateChanged', state);

    // Discrete transition events (complement `connectionStateChanged`).
    if (state === 'connected' && prev !== 'connected') {
      this.emit('connected');
    } else if (state === 'disconnected' && prev !== 'disconnected') {
      this.emit('disconnected', 'transport closed');
    }

    // A batch left open when the socket drops never gets its `BATCH -id`.
    // Every report, the second and late ones too; the second finds nothing.
    // A send waiting behind the key-registration gate is freed too, so a
    // task event among them fails now, at its turn's connection check,
    // rather than after the next connection's sign-in.
    if (state === 'disconnected') {
      this.endOpenBatches();
      this.msgSigRegistered();
    }
    // A new socket has not been welcomed yet; a dropped one never will be.
    if (state !== 'connected' || prev !== 'connected') {
      this._serverName = null;
      this._welcomed = false;
    }

    if (state === 'connected') {
      // A new socket: a refusal on the last one does not hold here. A
      // try-again verdict keeps the transport, which opens this socket.
      this._saslFailed = false;
      this.ackedCaps.clear();
      this.clearNickResume();
      this.enrollmentEpoch++;
      this.pendingEnrollment = null;
      const lookup = this.opts.keyLookup;
      if (lookup && lookup.originBase() === null) lookup.setDefaultOriginBase(this.serverOrigin);
      this.checker = lookup ? new SignatureChecker(lookup) : null;
      // Nothing waits into the next connection.
      this.actTails = new Map();
      this.actsEnded = settler<void>();
      this.taskHomes = new Map();
      let registrationSent = false;

      const sendRegistration = (token?: string) => {
        // A late broker resolution can fire after we've already torn the
        // socket down (failSignIn nulls `transport`). Don't register
        // onto a dead/replaced transport.
        if (registrationSent || !this.transport) return;
        registrationSent = true;
        this._awaitingWelcome = true;
        if (token && this.sasl) this.sasl.token = token;
        this.raw('CAP LS 302');
        this.raw(`NICK ${this._nick}`);
        this.raw(`USER ${this._nick} 0 * :freeq sdk`);
      };

      // Safety net so we never hang forever waiting on the broker. Must out-wait
      // the broker fetch (its own AbortController fires at 8s) so the broker
      // path's .then/.catch wins the race and we get a clean SASL attempt or a
      // clean failure — never a guest registration racing in underneath.
      const safetyTimer = setTimeout(() => {
        if (registrationSent) return;
        // The user authenticated: refuse to silently downgrade to a guest.
        if (this.sasl?.did) {
          this.failSignIn('Could not re-establish your session (timed out). Please sign in again.');
          return;
        }
        log.warn('[freeq-sdk] Registration safety timeout — sending as guest');
        this.sasl = null;
        sendRegistration();
      }, 15000);

      const brokerToken = this.opts.brokerToken;
      const brokerBase = this.opts.brokerUrl;

      // Skip broker refresh when we have token-based credentials (the
      // broker would re-mint them anyway) OR when we have a signer
      // (did:key auth: no broker needed, no token to refresh).
      if (this.skipBrokerRefresh && this.hasSaslCredentials) {
        this.skipBrokerRefresh = false;
        clearTimeout(safetyTimer);
        sendRegistration();
      } else if (this.sasl?.signer) {
        // did:key flow — bypass broker entirely.
        clearTimeout(safetyTimer);
        sendRegistration();
      } else if (brokerToken && brokerBase && this.sasl?.did) {
        const ctrl = new AbortController();
        const tm = setTimeout(() => ctrl.abort(), 8000);
        const brokerBody = JSON.stringify({ broker_token: brokerToken });
        const doFetch = () => fetch(`${brokerBase}/session`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: brokerBody,
          signal: ctrl.signal,
        });
        const fetchWithRetry = async (): Promise<any> => {
          for (let attempt = 0; attempt < 3; attempt++) {
            try {
              const r = await doFetch();
              if (r.status === 502 && attempt < 2) {
                await new Promise(resolve => setTimeout(resolve, 500 * (attempt + 1)));
                continue;
              }
              if (r.status === 401) throw new Error('broker token invalid');
              if (!r.ok) throw new Error('broker refresh failed');
              return r.json();
            } catch (e: any) {
              if (e?.name === 'AbortError' || attempt >= 2) throw e;
              await new Promise(resolve => setTimeout(resolve, 500 * (attempt + 1)));
            }
          }
          throw new Error('broker fetch exhausted retries');
        };
        fetchWithRetry()
          .then((session: { token: string; nick: string; did: string; handle: string }) => {
            clearTimeout(tm);
            clearTimeout(safetyTimer);
            sendRegistration(session.token);
          })
          .catch(() => {
            clearTimeout(tm);
            clearTimeout(safetyTimer);
            if (this.sasl?.token) {
              // We still hold a (possibly stale) token — let the server be the
              // judge. If it's dead the 904 path tears down cleanly. Better to
              // try than to assume failure.
              sendRegistration();
            } else if (this.sasl?.did) {
              // Authenticated user, broker refresh failed, no token to fall
              // back on: refuse to register as a guest. Surface + teardown so
              // the app re-auths instead of silently posting as GuestNNNNN.
              this.failSignIn('Could not refresh your session. Please sign in again.');
            } else {
              this.sasl = null;
              sendRegistration();
            }
          });
      } else {
        clearTimeout(safetyTimer);
        sendRegistration();
      }
    }
  }

  /** Whether a message/tag came from us. Prefers the account DID — robust to
   *  nick case and to force-renames across our own sessions, unlike a raw nick
   *  compare (a stale `_nick` made our own DM echoes look like incoming DMs,
   *  spawning a phantom self-DM buffer + notification). Falls back to nick. */
  private isSelfSender(from: string, tags?: Record<string, string>): boolean {
    const acct = tags?.['+freeq.at/account'] ?? tags?.['account'];
    if (acct && this._authDid && acct === this._authDid) return true;
    return from.toLowerCase() === this._nick.toLowerCase();
  }

  private didForNick(targetNick: string): string | undefined {
    // Internal cache first (populated from WHOIS 330 + JOIN account tags).
    // Falls back to the legacy external `nickToDid` resolver an app layer
    // may have set. New code should use the public `getDidForNick()`.
    return this._nickToDid.get(targetNick.toLowerCase()) ?? this.nickToDid?.(targetNick);
  }

  /**
   * Canonical DM identity for a peer — its DID when known, else the peer
   * unchanged (see `address.ts`). Used as BOTH the wire target we address and
   * the local buffer key we file under, so "bob" and "did:plc:bob" are one
   * conversation and a DID-addressed DM reaches the right identity on any
   * server. A guest / unresolved nick passes through, so nick DMs are intact.
   *
   * Buffer keying additionally consults the REVERSE of the display binding
   * (DID→nick, learned from the server's conversation list): for an OFFLINE
   * peer nothing this session teaches nick→DID, so without the reverse an
   * echo or incoming line addressed by nick files under a nick thread while
   * the server persists the same conversation under the DID — one person,
   * two buffers. The reverse binding is server-asserted conversation
   * identity, safe for grouping; wire ADDRESSING stays strict (didForNick
   * only) so routing semantics never ride a possibly-stale display nick.
   */
  private dmKey(peer: string): string {
    return dmPeerKey(peer, (n) => this.didForNick(n) ?? this.reverseDidForNick(n));
  }

  /** Strict resolver for wire targets: DID only when addressing-grade known. */
  private wireDmTarget(peer: string): string {
    return dmPeerKey(peer, (n) => this.didForNick(n));
  }

  /**
   * What a send addresses on the wire: a channel unchanged, a DM peer by DID
   * when we know it. Every send path resolves through here, so a target's
   * wire form cannot depend on which kind of event is being sent.
   */
  private wireTargetFor(target: string): string {
    const isChannel = target.startsWith('#') || target.startsWith('&');
    return isChannel ? target : this.wireDmTarget(target);
  }

  /** The DID whose known display nick is `nick`, if exactly that binding exists. */
  private reverseDidForNick(nick: string): string | undefined {
    const lc = nick.toLowerCase();
    for (const [did, n] of this._didToNick) {
      if (n === lc) return did;
    }
    return undefined;
  }

  /** The recipient DID for a DM target that may be a nick or already a DID. */
  private remoteDidFor(target: string): string | undefined {
    return isDid(target) ? target : this.didForNick(target);
  }

  /**
   * Learn a sender's nick↔DID binding from an inbound message's `account`
   * tag. Without this, the first DM from a peer we share no channel with (so
   * no JOIN/WHOIS taught us their DID) would key under the bare nick while
   * our own sends key under the DID — splitting one conversation in two.
   *
   * The server stamps the tag for any sender holding an account, so it is the
   * same authority as an extended JOIN and is worth learning from whatever
   * venue it arrives through — a DM, a channel, or a history replay. A peer
   * whose only appearance is one line in a channel is still a peer we can
   * name, and for a did:key, which has no profile behind it, this tag is the
   * only thing that ever will.
   *
   * `from` is always a sender, never a target; the channel guard below is
   * belt and braces against a caller that confuses the two.
   */
  private rememberSenderDid(
    from: string,
    tags?: Record<string, string>,
    verdict?: Verdict,
  ): void {
    const did = tags?.['+freeq.at/account'] ?? tags?.['account'];
    if (!did || !isDid(did) || !from || from.startsWith('#') || from.startsWith('&')) return;
    // Whatever is already on screen resolved this peer's name before we knew
    // it. Say so, or a thread keyed by the DID wears the raw DID until
    // something unrelated happens to re-render it.
    if (this.learn(from, did, verdict?.state === 'device')) this.emit('memberDid', from, did);
  }

  /**
   * Learn a nick↔DID pairing. Returns true when it is new or changed — the
   * caller emits `memberDid` exactly then.
   *
   * `verified`: the message that taught it carried a device verdict. A
   * verified pairing replaces any other; an unverified one replaces nothing
   * that was learned verified. Twin of the Rust `DidMapsState::learn`.
   */
  private learn(nick: string, did: string, verified: boolean): boolean {
    const lc = nick.toLowerCase();
    const current = this._nickToDid.get(lc);
    if (!verified && current !== did && this._verifiedNicks.has(lc)) return false;
    const isNews = current !== did || this._didToNick.get(did) !== lc;
    if (verified) this._verifiedNicks.add(lc);
    else if (current !== did) this._verifiedNicks.delete(lc);
    // A DID keeps one nick: drop the pairing this one replaces.
    const previous = this._didToNick.get(did);
    if (previous !== undefined && previous !== lc) {
      this._nickToDid.delete(previous);
      this._verifiedNicks.delete(previous);
    }
    this._nickToDid.set(lc, did);
    this._didToNick.set(did, lc);
    return isNews;
  }

  /** Resolve nick to DID — set by the app layer for E2EE support. */
  nickToDid: ((nick: string) => string | undefined) | null = null;

  /** Parse a `+freeq.at/event=*` TAGMSG and emit `coordinationEvent`.
   *  The TAGMSG is the event — the server stores the event from it, and it
   *  carries the event's id under its own signature. A PRIVMSG carrying
   *  event tags is a rendering of the event (the human-readable companion),
   *  so it fires `message`, never `coordinationEvent`. De-dupes by eventId
   *  against echo and multi-path delivery. */
  private emitCoordinationEvent(
    channel: string,
    from: string,
    tags: Record<string, string>,
    verdict?: Verdict,
  ): CoordinationEventPayload | undefined {
    const eventType = tags['+freeq.at/event'];
    if (!eventType) return;
    // A signed event through an adopting server arrives with the id in
    // `msgid` (the server adopts the signed id and strips the eventid tag);
    // through a server that predates adoption, in `+freeq.at/eventid`
    // verbatim; a legacy emitter's event, in its self-minted `msgid`.
    const eventId =
      tags[signing.EVENT_ID_TAG] ||
      tags['msgid'] ||
      '';
    if (eventId) {
      const now = Date.now();
      const seen = this._seenCoordinationEvents.get(eventId);
      if (seen !== undefined && now - seen < 30_000) return; // dup
      this._seenCoordinationEvents.set(eventId, now);
      // Trim periodically.
      if (this._seenCoordinationEvents.size > 1000) {
        const cutoff = now - 30_000;
        for (const [k, t] of this._seenCoordinationEvents) {
          if (t < cutoff) this._seenCoordinationEvents.delete(k);
        }
      }
    }
    // Payload is percent-encoded JSON by convention, not by guarantee. A tag
    // that arrived is never dropped: what does not decode keeps its wire bytes
    // and what does not parse rides on as the decoded string, so a consumer
    // can show a reader what was actually sent.
    let payload: unknown = null;
    let payloadRaw: string | undefined;
    const rawPayload = tags['+freeq.at/payload'];
    if (rawPayload) {
      try {
        payloadRaw = decodeURIComponent(rawPayload);
      } catch {
        payloadRaw = rawPayload;
      }
      try {
        payload = JSON.parse(payloadRaw);
      } catch {
        payload = payloadRaw;
      }
    }
    const did = this.getDidForNick(from);
    const taskId = tags['+freeq.at/ref'] || tags['+freeq.at/task-id'];
    const evidenceType = tags['+freeq.at/evidence-type'];
    const eventPayload: CoordinationEventPayload = {
      channel,
      from,
      did,
      eventType,
      eventId,
      taskId: taskId || undefined,
      evidenceType: evidenceType || undefined,
      payload,
      payloadRaw,
      tags,
      ...(verdict ? { verdict } : {}),
    };
    this.emit('coordinationEvent', eventPayload);
    return eventPayload;
  }

  /**
   * Emit `actEvent` for a TAGMSG carrying act tags.
   *
   * The TAGMSG *is* the event — the server files it from this line — and this
   * is the one place `actEvent` fires. The companion prose line is an
   * ordinary message and keeps arriving as `message` — for a history batch,
   * inside `historyBatch`, which is why the TAGMSG handler holds a batched
   * event and calls this at batch end instead.
   *
   * Deduped by event id. Three things produce the same id twice: our own echo,
   * the JOIN replay a channel hands a joiner, and the CHATHISTORY that joiner
   * asks for next. The last two are the ledger item
   * `act-events-replay-twice-to-a-joiner`, and dropping the second sighting
   * here is where it closes.
   */
  private emitActEvent(
    buffer: string,
    from: string,
    tags: Record<string, string>,
    replayed: boolean,
    verdict?: Verdict,
    ruling?: RulingCheck,
  ): ActEventPayload | undefined {
    const fields: Record<string, string> = {};
    for (const [name, value] of Object.entries(tags)) {
      if (signing.isActTag(name)) fields[signing.strippedTagName(name)] = value;
    }
    if (Object.keys(fields).length === 0) return;

    // A signed event through an adopting server arrives with the id in
    // `msgid` (the server adopts the signed id and strips the eventid tag);
    // through one that predates adoption, in `+freeq.at/eventid` verbatim.
    const eventId = tags[signing.EVENT_ID_TAG] || tags['msgid'] || '';
    if (!eventId) return;
    const now = Date.now();
    const seen = this._seenActEvents.get(eventId);
    if (seen !== undefined && now - seen < ACT_EVENT_DEDUPE_MS) return;
    this._seenActEvents.set(eventId, now);
    if (this._seenActEvents.size > 4096) {
      const cutoff = now - ACT_EVENT_DEDUPE_MS;
      for (const [k, t] of this._seenActEvents) {
        if (t < cutoff) this._seenActEvents.delete(k);
      }
    }

    // An opener carries no `act-id`: its own event id is the task's, for the
    // rest of the task's life. Every later move names that id.
    const payload: ActEventPayload = {
      channel: buffer,
      from,
      did: tags['+freeq.at/from'] || tags['account'] || undefined,
      kind: fields['act'] || '',
      verb: fields['act-verb'] || '',
      eventId,
      taskId: fields['act-id'] || eventId,
      fields,
      tags,
      sigTag: tags[signing.SIG_TAG] || undefined,
      // From history, not from the line's `time`: server-time puts `time`
      // on every live line too.
      replayed,
      ...(verdict ? { verdict } : {}),
      ...(ruling ? { ruling } : {}),
    };
    this.emit('actEvent', payload);
    return payload;
  }

  /**
   * Put a task event in line behind the one before it on its task, and emit
   * it as `ActLine` (Rust) does: a ruling waits for its history batch, if
   * one is open, to close, then, at most `RULING_WAIT_MS`, for its verdict
   * and whether it counts; an event behind a ruling waits for it. A ruling
   * of a batch the connection's end cut off is dropped, as every held event
   * of such a batch is, and so is every event behind it on its task, for
   * the replay to bring back in order; none of them was emitted, so none
   * holds a sighting. One still being checked when the connection ends is
   * dropped the same way. `item.verdict` is a
   * carrier, set when the line's verdict settles, so the event goes up with
   * the settled verdict if one has come, else the delivered one, and the
   * `verdict` event follows it.
   */
  private waitInLine(
    taskId: string,
    item: { buffer: string; from: string; tags: Record<string, string>; verdict?: Verdict },
    replayed: boolean,
    batch: Batch | undefined,
    ahead: Promise<boolean> | undefined,
    ruling: { look: Line } | null,
  ): void {
    const ended = this.actsEnded.promise;
    const checker = this.checker;
    const closed = batch ? (batch.actsSettled ??= settler()).promise : null;
    // Open once the event has gone up, or is known never to: a ruling's
    // `verdict` waits on it, so it follows the event, as in the Rust SDK.
    const up = settler<void>();
    const tail = (async () => {
      const state = closed ? await closed : 'closed';
      let result: Judgment | undefined;
      let dropped = state === 'cut';
      if (ruling && !dropped) {
        // Null: still being checked when the connection ended, so dropped,
        // as a cut batch's ruling is, for the replay to bring back.
        const settled = await this.settleRuling(taskId, item, ruling.look, checker, ended, up.promise);
        if (settled === null) dropped = true;
        else result = settled;
      }
      const aheadWentUp = ahead ? await ahead : true;
      if (dropped || !aheadWentUp) return false;
      // A ruling that fails its check, or whose referee cannot be known, is
      // thrown out here, before any app or bot sees it, and is not taken as
      // seen (`emitActEvent` takes it), so a copy of its id cannot hide the
      // genuine ruling and a replay or history read checks it again. What
      // waits behind it goes on as if it had gone up, and its `verdict`
      // follows (`up` opens).
      if (result === 'fails' || result === 'referee-unknown') return true;
      this.emitActEvent(item.buffer, item.from, item.tags, replayed, item.verdict, result);
      return true;
    })();
    this.actTails.set(taskId, tail);
    void tail.finally(() => {
      up.settle();
      if (this.actTails.get(taskId) === tail) this.actTails.delete(taskId);
    });
  }

  /**
   * Whether a ruling counts, once its verdict and its check have settled, or
   * cannot check when the wait runs out first; null when the connection
   * ends first, and the ruling is dropped. The
   * ruling's own verdict check starts here, once its task's opener is known,
   * so its verdict and its judgment check one document: for a DM task, the
   * task's own venue. The verdict goes on `item` at once, and out as
   * `verdict` once `up` opens: after the event, whatever the ruling's result.
   */
  private async settleRuling(
    taskId: string,
    item: { verdict?: Verdict },
    look: Line,
    checker: SignatureChecker | null,
    ended: Promise<void>,
    up: Promise<void>,
  ): Promise<Judgment | null> {
    let result: Judgment = 'cannot-check';
    let waitTimer: ReturnType<typeof setTimeout> | undefined;
    let checkTimer: ReturnType<typeof setTimeout> | undefined;
    const checkBy = new Promise<undefined>((resolve) => {
      checkTimer = setTimeout(() => resolve(undefined), RULING_CHECK_WAIT_MS);
    });
    // Whether the opener was learned, or found not learnable, before the
    // check's time ran out: if not, the time running out means the app
    // could not learn the referee, not that the referee's site is slow.
    let openerSettled = false;
    const learned = this.homeOf(taskId).then((o) => {
      openerSettled = true;
      return o;
    });
    const opener = Promise.race([learned, checkBy]);
    // A read of the opener still under way when the check's time runs out
    // is dropped, so the next ruling on the task asks again, as the Rust
    // SDK's cell is left empty when its read is given up.
    void checkBy.then(() => this.dropHungRead(taskId));
    // A signature that cannot be read is no signature: `judgeRuling` fails
    // it on a task that names its referee, as the server drops it.
    // A DM line signed in a readable form, its signer named, whose venue
    // cannot be built only because this session's own DID is not known yet,
    // cannot be checked, which is not a failure.
    const corrected = opener.then(async (o) => {
      const first = await firstLook(look).catch(() => null);
      const noSessionVenue =
        first?.kind === 'unverifiable' &&
        first.kid !== undefined &&
        !(look.target.startsWith('#') || look.target.startsWith('&')) &&
        !look.ownDid &&
        (look.tags['+freeq.at/from'] ?? look.tags['freeq.at/from']) !== undefined;
      if (noSessionVenue) return 'no-session' as const;
      // Its opening post proven altered: checked under no opener, as the
      // venue its target gives in a channel, unverifiable in a DM.
      return first?.kind === 'check'
        ? { msgid: first.signed.msgid, look: underTaskVenue(first.signed, o, look.ownDid) }
        : null;
    });
    const signed = corrected.then((c) =>
      c !== null && c !== 'no-session' && c.look.kind === 'check' ? c.look.signed : null,
    );
    // Started whatever happens below, so the line gets a final verdict. A
    // ruling whose DM pair is unknown gets the verdict an unbuildable venue
    // gets (`checkLater`), with no key looked up; so does one whose first
    // look is no check (its pair needs this session's DID, or it names no
    // signer), as the Rust SDK settles such a line at delivery.
    const verdict = corrected.then(async (c) => {
      if (!checker || item.verdict?.state !== 'pending') return;
      let settled: Verdict;
      let msgid: string;
      if (c === null || c === 'no-session') {
        settled = { state: 'unverifiable', kid: item.verdict.kid };
        // The line's own id, read as `firstLook` reads it.
        msgid = (look.tags[signing.EVENT_ID_TAG] ?? look.tags['freeq.at/eventid']) || look.tags['msgid'] || '';
      } else if (c.look.kind === 'check') {
        msgid = c.msgid;
        try {
          settled = await checker.resolve(c.look.signed);
        } catch {
          settled = { state: 'unverifiable', kid: c.look.signed.kid };
        }
      } else {
        msgid = c.msgid;
        settled = { state: 'unverifiable', kid: c.look.kind === 'unverifiable' ? c.look.kid : undefined };
      }
      item.verdict = settled;
      // Not once a reconnect has replaced the checker: the ruling was
      // dropped with its connection, as the line checker drops a verdict.
      void up.then(() => {
        if (this.checker === checker) this.emit('verdict', msgid, settled);
      });
    });
    const judged = Promise.race([
      // Its opening post proven altered: it fails at once, before the venue
      // step, which in a DM needs that post.
      // Its DM pair unknown (no session DID yet, or no opener to give it):
      // its referee cannot be known.
      Promise.all([opener, corrected, signed]).then(([o, c, s]) =>
        c === 'no-session'
          ? ('referee-unknown' as const)
          : o?.altered
            ? ('fails' as const)
            : c?.look.kind === 'unverifiable'
              ? ('referee-unknown' as const)
              : this.judgeRuling(o, s, checker),
      ),
      // Run out of time: with the opener known, the referee's site is slow
      // and it goes up unchecked; else its referee could not be learned.
      checkBy.then((): Judgment => (openerSettled ? 'cannot-check' : 'referee-unknown')),
    ]).then((r) => {
      result = r;
    });
    void Promise.allSettled([opener, judged]).then(() => clearTimeout(checkTimer));
    let outcome: 'settled' | 'wait' | 'ended';
    try {
      outcome = await Promise.race([
        Promise.all([verdict, judged]).then(() => 'settled' as const),
        // Thrown out at once: the events behind it on its task do not wait
        // for its line's verdict, which still goes out after `up`.
        judged.then(() => (hiddenRuling(result) ? ('settled' as const) : new Promise<never>(() => {}))),
        new Promise<'wait'>((resolve) => {
          waitTimer = setTimeout(() => resolve('wait'), RULING_WAIT_MS);
        }),
        ended.then(() => 'ended' as const),
      ]);
    } finally {
      clearTimeout(waitTimer);
    }
    return outcome === 'ended' ? null : result;
  }

  /**
   * Whether a ruling counts: only on a task whose opener names its referee,
   * and then only signed by that referee, with a key its own site lists,
   * before the key stopped counting. A ruling under the connected server's
   * own host is checked against its key set, which is its own list. Never
   * rejects. Twin of the Rust `ActLine::judge`.
   */
  private async judgeRuling(
    opener: TaskOpener | undefined,
    signed: Signed | null,
    checker: SignatureChecker | null,
  ): Promise<Judgment> {
    const lookup = this.opts.keyLookup;
    try {
      if (!checker || !lookup) return 'cannot-check';
      // No opening post it has, could read, and could check: the app
      // cannot know the referee.
      if (opener === undefined) return 'referee-unknown';
      // Its opening post proven altered: nothing the referee signs counts.
      if (opener.altered) return 'fails';
      // Its opening post under a key the app cannot trust or find, or
      // missing from the history: the app cannot know the referee.
      if (opener.untrusted || opener.missing) return 'referee-unknown';
      const home = opener.home;
      if (!home) return 'cannot-check';
      if (signed === null) return 'fails';
      if (signed.did !== home) return 'fails';
      // The connected server's key set is the referee's own list only when
      // the host the lookup reads is the referee's own host: a name the
      // server merely claims for itself proves nothing.
      const fromSet = isOwnHostOf(lookup.originBase(), home)
        ? await checker.serverRulingKey(home, signed.kid)
        : null;
      const answer = fromSet ?? (await lookup.ownHostAnswer(home, signed.kid));
      if (answer.state === 'listed') return await rulingAgainst(signed, answer.publicKey, answer.retiredAt);
      return answer.state === 'not-listed' ? 'fails' : 'cannot-check';
    } catch {
      return 'cannot-check';
    }
  }

  /**
   * Name `taskId`'s referee from its opener once the opener's signature
   * checks: at once when its delivered verdict is final and checks; when its
   * check (`checked`) settles and checks, the history read instead when it
   * does not; never from an opener that does not check. The first opener's
   * answer is kept: a ruling asking meanwhile waits for this one. What a
   * fetched copy gave, a copy found altered included, is replaced once this
   * opener checks, never while its check is pending. Its venue is the one
   * its own check rebuilt. Twin of the Rust `name_once_checked`.
   */
  private nameOnceChecked(
    taskId: string,
    home: string | null,
    venue: string | null,
    delivered: Verdict | undefined,
    checked: Promise<Verdict>,
    signed: Promise<Signed | null>,
  ): void {
    // Its check, asked once more when it rests on a key only the server
    // vouched for (`openerVerdict`).
    const settledOf = (settled: Verdict): Promise<Verdict> =>
      signed.then((s) => (s && this.checker ? this.openerVerdict(s, settled, this.checker) : settled));
    // Named unless a checked live opener's answer is already held: what a
    // fetched copy gave, under way, failed, answered or found altered, gives
    // way.
    const name = (): void => {
      if (this.taskHomes.get(taskId)?.read !== false) this.keepHome(taskId, Promise.resolve({ home, venue }), false);
    };
    if (delivered?.state !== 'pending') {
      if (delivered !== undefined && checksOut(delivered)) name();
      return;
    }
    if (this.taskHomes.has(taskId)) {
      void checked.then(settledOf).then((settled) => {
        if (checksOut(settled)) name();
      });
      return;
    }
    const abort = new AbortController();
    const naming = checked.then(settledOf).then((settled) => {
      if (checksOut(settled)) return { home, venue };
      // Read instead: from here on, what it gives is a fetched copy's.
      const held = this.taskHomes.get(taskId);
      if (held?.home === naming) held.read = true;
      return this.readHome(taskId, abort.signal);
    });
    this.keepHome(taskId, naming, false, abort);
    // A history that could not be read is read again for the next ruling.
    naming.catch(() => {
      if (this.taskHomes.get(taskId)?.home === naming) this.taskHomes.delete(taskId);
    });
  }

  /** What `taskId`'s opener says; undefined when the opener was not seen
   *  and its history could not be read and checked. Rulings of one task
   *  asking at once share one read; an opener that checks while it is under
   *  way answers instead when it fails or finds a copy that does not name
   *  the referee. Such a kept copy is checked again from its bytes when it
   *  is due (`recheckDue`), with no history read, and changed in place. */
  private async homeOf(taskId: string): Promise<TaskOpener | undefined> {
    const entry = this.taskHomes.get(taskId);
    // Held before this ruling asked: only such a copy can be due.
    let held = entry?.settled === true;
    let known = entry?.home;
    if (known === undefined) {
      const abort = new AbortController();
      const reading = this.readHome(taskId, abort.signal);
      known = reading;
      this.keepHome(taskId, reading, true, abort);
      // A history that could not be read, or whose opener could not be
      // checked, is read again for the next ruling.
      reading.catch(() => {
        if (this.taskHomes.get(taskId)?.home === reading) this.taskHomes.delete(taskId);
      });
    }
    let answer: TaskOpener | undefined;
    try {
      answer = await known;
      if (openerChecked(answer)) return answer;
    } catch {
      answer = undefined;
    }
    // An opener that checked while the read was under way replaced it:
    // what the map holds now is awaited once more.
    const now = this.taskHomes.get(taskId);
    if (now !== undefined && now.home !== known) {
      held = now.settled;
      try {
        answer = await now.home;
      } catch {
        return undefined;
      }
      if (openerChecked(answer)) return answer;
    }
    if (!held || answer === undefined || !(await this.recheckDue(answer))) return answer;
    let checked: TaskOpener;
    try {
      checked = await this.checkedSigned(answer.signed!, this.checker!);
    } catch {
      // Still pending is no answer: the kept copy and its time stand.
      return answer;
    }
    Object.assign(
      answer,
      { altered: undefined, untrusted: undefined, keyNotFound: undefined, since: undefined, signed: undefined },
      checked,
    );
    return answer;
  }

  /**
   * Whether a kept copy that does not name the referee is checked again now:
   * one altered or untrusted once the lookup's ttl has passed since it was
   * checked; one whose key was found nowhere as soon as the lookup remembers
   * no miss for it, which it does not when a source failed. A copy missing
   * from the history, or with nothing to check, never is. Twin of the Rust
   * `recheck_due`.
   */
  private async recheckDue(kept: TaskOpener): Promise<boolean> {
    const lookup = this.opts.keyLookup;
    if (!lookup || !this.checker || kept.signed === undefined || kept.since === undefined) return false;
    if (kept.keyNotFound) return !(await lookup.holdsMiss(kept.signed.did, kept.signed.kid));
    return Date.now() - kept.since >= lookup.ttl();
  }

  private keepHome(taskId: string, home: Promise<TaskOpener>, read: boolean, abort?: AbortController): void {
    this.taskHomes.delete(taskId);
    const entry: TaskHome = { home, read, settled: false, ...(abort ? { abort } : {}) };
    this.taskHomes.set(taskId, entry);
    const settle = (): void => {
      entry.settled = true;
    };
    home.then(settle, settle);
    while (this.taskHomes.size > TASK_HOMES_HELD) {
      const oldest = this.taskHomes.keys().next().value;
      if (oldest === undefined) break;
      this.taskHomes.delete(oldest);
    }
  }

  /** Drop `taskId`'s opener read when it is a fetched copy's still under
   *  way, and give up its request: a ruling's check ran out of time waiting
   *  on it. A live opener's pending check is kept: it holds that opener's
   *  answer. */
  private dropHungRead(taskId: string): void {
    const held = this.taskHomes.get(taskId);
    if (held === undefined || !held.read || held.settled) return;
    this.taskHomes.delete(taskId);
    held.abort?.abort();
  }

  /**
   * An opening post's verdict, once more when it rests on a key only the
   * connected server vouched for: its poster's records are taken again
   * through the connected server (`relistVouched`, at most once per poster
   * per the lookup's ttl, the server's key kept when nothing is published),
   * and the post is checked once more, so a key published since names the
   * referee. A chat line keeps the vouched layer: only an opening post asks.
   * Twin of the Rust `opener_verdict`.
   */
  private async openerVerdict(signed: Signed, verdict: Verdict, checker: SignatureChecker): Promise<Verdict> {
    const lookup = this.opts.keyLookup;
    if (!lookup || verdict.state !== 'device' || verdict.layer !== 'vouched') return verdict;
    await lookup.relistVouched(signed.did, signed.kid);
    return checker.resolve(signed);
  }

  /**
   * What `taskId`'s opener says, read from the task's history on the
   * connected server and checked (`checkedOpener`); given up when `signal`
   * aborts.
   */
  private async readHome(taskId: string, signal?: AbortSignal): Promise<TaskOpener> {
    const history = await this.readTaskHistory(taskId, this.serverOrigin, signal);
    return this.checkedOpener(history.events, taskId, this.checker);
  }

  /**
   * What `taskId`'s opener among `events` (a task's history, or the openers
   * a channel's audit sends) says, once its own signature is checked as a
   * live opener's is (`checkedSigned`); marked missing when it is not among
   * them, and altered when it carries no document or signature that can be
   * read, as a ruling's is. Rejects when this client checks no signatures.
   * Twin of the Rust `checked_opener_in`.
   */
  private async checkedOpener(
    events: readonly { event_id?: string; canonical?: string | null; signature?: string | null }[],
    taskId: string,
    checker: SignatureChecker | null,
  ): Promise<TaskOpener> {
    if (!checker) throw new Error('this client checks no signatures');
    const event = events.find((e) => e.event_id === taskId);
    if (!event) return { home: null, venue: null, missing: true };
    const act = historyAct(event);
    if (act === undefined || act.signed === null) return { home: null, venue: null, altered: true };
    return this.checkedSigned(act.signed, checker);
  }

  /**
   * What a fetched opener says once its signature is checked: the referee
   * it names and the venue it was signed for (its document's `act-home` and
   * `target`) when it checks; marked altered when its signature contradicts
   * its key (invalid, made at or after the key stopped counting, or a found
   * key that cannot check it); marked untrusted when its key is one only the
   * connected server vouched for or the server's own, or was found nowhere.
   * Each but a copy that checks keeps `signed` and the time, so a later
   * ruling can check it again with no history read. Rejects when it is still
   * pending, which a finished check never is. Twin of the Rust
   * `checked_opener`.
   */
  private async checkedSigned(signed: Signed, checker: SignatureChecker): Promise<TaskOpener> {
    let verdict: Verdict;
    try {
      verdict = await this.openerVerdict(signed, await checker.resolve(signed), checker);
    } catch {
      verdict = { state: 'unverifiable', kid: signed.kid };
    }
    const standing = openerStanding(verdict);
    if (standing === 'checks') {
      const doc = signed.doc;
      if (doc.kind !== 'act') throw new Error('the opener is no task event');
      return { home: doc.tags['+freeq.at/act-home'] ?? null, venue: doc.venue };
    }
    const kept = { home: null, venue: null, since: Date.now(), signed };
    switch (standing) {
      case 'altered':
        return { ...kept, altered: true };
      case 'untrusted':
        return { ...kept, untrusted: true };
      case 'key-not-found':
        return { ...kept, untrusted: true, keyNotFound: true };
      default:
        throw new Error("the opener's check has not finished");
    }
  }

  /**
   * `taskId`'s history as the server answers it (`GET /api/v1/actions/{id}`)
   * under `origin`, the connected server's by default, with the session
   * bearer, which a DM's or a private channel's history needs; given up
   * when `signal` aborts.
   */
  private async readTaskHistory(taskId: string, origin = this.serverOrigin, signal?: AbortSignal): Promise<TaskHistory> {
    const path = `/api/v1/actions/${encodeURIComponent(taskId)}`;
    const body = (await this.readApi(path, origin, signal)) as TaskHistory;
    if (!Array.isArray(body?.events)) throw new Error('the task history holds no events');
    return body;
  }

  /**
   * The JSON the server answers at `path` under `origin`, the connected
   * server's by default, with the session bearer, and no time limit of its
   * own, as the SDK's other reads have none; given up when `signal`
   * aborts. A status other than OK rejects with an error whose `status` is
   * that status.
   */
  private async readApi(path: string, origin = this.serverOrigin, signal?: AbortSignal): Promise<unknown> {
    const bearer = this._apiBearer;
    const res = await fetch(`${origin}${path}`, {
      headers: bearer ? { Authorization: `Bearer ${bearer}` } : {},
      ...(signal ? { signal } : {}),
    });
    if (!res.ok) throw Object.assign(new Error(`${path} answered ${res.status}`), { status: res.status });
    return await res.json();
  }

  /**
   * A task's history as the server holds it, with every ruling in it that
   * fails its referee check left out, as a failing ruling never fires
   * `actEvent`, and every receipt the server marked ignored (filed, not
   * acted on, its link not the task's home); a ruling that counts or
   * cannot be checked stays, and every field the server sent is kept. Each ruling is judged as a live one is,
   * over the document rebuilt from its stored canonical and signature, the
   * referee being the one the opener in the same answer names, once that
   * opener's own signature checks (`checkedOpener`); they are judged
   * together, so asks of one referee share its read, all within
   * `RULING_CHECK_WAIT_MS` with the opener's check, and one not judged by
   * then stays. Read with the
   * session bearer and no time limit of its own, under `opts.origin` when
   * given (a web page reads under its own), else the connected server's.
   * Rejects when the history cannot be read. Twin of the Rust
   * `ClientHandle::task_history`.
   */
  async taskHistory(actId: string, opts: { origin?: string } = {}): Promise<TaskHistory> {
    const history = await this.readTaskHistory(actId, opts.origin);
    const checker = this.checker;
    // Run out of time before the opener was checked: its referee could not
    // be learned; after, the referee's site is slow and the ruling stays.
    let openerSettled = false;
    let checkTimer: ReturnType<typeof setTimeout> | undefined;
    const checkBy = new Promise<Judgment>((resolve) => {
      checkTimer = setTimeout(
        () => resolve(openerSettled ? 'cannot-check' : 'referee-unknown'),
        RULING_CHECK_WAIT_MS,
      );
    });
    const opener = this.checkedOpener(history.events, actId, checker)
      .catch(() => undefined)
      .then((o) => {
        openerSettled = true;
        return o;
      });
    try {
      const results = await Promise.all(
        history.events.map((event) => {
          const signed = historyRuling(event);
          return signed === undefined
            ? null
            : Promise.race([opener.then((o) => this.judgeRuling(o, signed, checker)), checkBy]);
        }),
      );
      return {
        ...history,
        events: history.events.filter((event, at) => !hiddenRuling(results[at] ?? undefined) && event.confirm_state !== 'ignored'),
      };
    } finally {
      clearTimeout(checkTimer);
    }
  }

  /**
   * A channel's audit as the server answers it
   * (`GET /api/v1/channels/{name}/audit`), with every task step the server
   * marked ignored left out, every task step that is a ruling failing its
   * referee check left out, and every receipt riding on a step that fails
   * its check taken off that step, the step staying; a ruling that counts
   * or cannot be checked stays, and every other row and field is kept as
   * sent. Each ruling is judged as `taskHistory` judges one, the referee
   * being the one its task's opener names, from the openers the answer
   * sends once each one's own signature checks, their signers' keys looked
   * up together; a task whose opener the answer lacks (an older server)
   * has its history read once. Each ruling's opener and its judgment run within
   * one `RULING_CHECK_WAIT_MS` for the call; one not judged by then stays.
   * A row with no stored document, as an older server sends, is not
   * judged. Read with the session bearer and no time limit of its own,
   * under `opts.origin` when given, else the connected server's. Rejects
   * when the audit cannot be read, with the HTTP status as the error's
   * `status` when the server refused it.
   */
  async channelAudit(
    channel: string,
    opts: { actor?: string; limit?: number; origin?: string } = {},
  ): Promise<ChannelAudit> {
    const query = new URLSearchParams();
    if (opts.limit !== undefined) query.set('limit', String(opts.limit));
    if (opts.actor) query.set('actor', opts.actor);
    const path = `/api/v1/channels/${encodeURIComponent(channel.replace(/^#/, ''))}/audit`;
    const asked = query.toString();
    const audit = (await this.readApi(asked ? `${path}?${asked}` : path, opts.origin)) as ChannelAudit;
    if (!Array.isArray(audit?.timeline)) throw new Error('the channel audit holds no timeline');
    const checker = this.checker;
    const openers = Array.isArray(audit.openers) ? audit.openers : [];
    // The openers' signers' records and keys in one request each, as a
    // closed batch's held checks are (`startDeferredChecks`), before the
    // first opener is checked.
    const lookup = this.opts.keyLookup;
    let prefetched: Promise<void> | undefined;
    const prefetch = (): Promise<void> =>
      (prefetched ??= (async () => {
        const all = openers.flatMap((e) => historyAct(e)?.signed ?? []).filter((s) => isDid(s.did));
        // A did:key signer's key is read from its DID: nothing to ask.
        const fromDid = await Promise.all(all.map((s) => didKeyAnswer(s.did, s.kid)));
        const signers = all.filter((_, at) => fromDid[at] === null);
        if (!lookup || !checker || signers.length === 0) return;
        await lookup.prefetch([...new Set(signers.map((s) => s.did))]).catch(() => undefined);
        await lookup.prefetchKeys(signers.map((s): KeyPair => [s.did, s.kid])).catch(() => undefined);
      })());
    // Each task's opener once for the call: from the answer, checked, else
    // its history, whose rulings asking at once share one read.
    const homes = new Map<string, Promise<TaskOpener | undefined>>();
    // The tasks whose opener was learned, or found not learnable, so far.
    const settled = new Set<string>();
    const openerOf = (taskId: string): Promise<TaskOpener | undefined> => {
      let home = homes.get(taskId);
      if (home === undefined) {
        home = (
          openers.some((e) => e.event_id === taskId)
            ? prefetch()
                .then(() => this.checkedOpener(openers, taskId, checker))
                .catch(() => undefined)
            : this.homeOf(taskId)
        ).then((o) => {
          settled.add(taskId);
          return o;
        });
        homes.set(taskId, home);
      }
      return home;
    };
    let checkTimer: ReturnType<typeof setTimeout> | undefined;
    const checkBy = new Promise<void>((resolve) => {
      checkTimer = setTimeout(resolve, RULING_CHECK_WAIT_MS);
    });
    // Run out of time as `taskHistory`'s check does: before the task's
    // opener was learned, its referee could not be; after, it stays.
    const judge = (taskId: unknown, event: unknown): Promise<Judgment> | null => {
      if (typeof taskId !== 'string' || typeof event !== 'object' || event === null) return null;
      const signed = historyRuling(event as { canonical?: string; signature?: string | null });
      if (signed === undefined) return null;
      return Promise.race([
        openerOf(taskId).then((opener) => this.judgeRuling(opener, signed, checker)),
        checkBy.then((): Judgment => (settled.has(taskId) ? 'cannot-check' : 'referee-unknown')),
      ]);
    };
    try {
      const rows = await Promise.all(
        audit.timeline.map(async (row): Promise<ChannelAuditRow | null> => {
          if (row.category !== 'act') return row;
          const details = row.details ?? {};
          if (details.confirm_state === 'ignored') return null;
          const [own, ofReceipt] = await Promise.all([
            judge(details.act_id, row),
            judge(details.act_id, details.receipt),
          ]);
          if (hiddenRuling(own ?? undefined)) return null;
          if (!hiddenRuling(ofReceipt ?? undefined)) return row;
          const { receipt: _receipt, ...kept } = details;
          return { ...row, details: kept };
        }),
      );
      return { ...audit, timeline: rows.filter((row): row is ChannelAuditRow => row !== null) };
    } finally {
      clearTimeout(checkTimer);
    }
  }

  /**
   * Sign an outgoing mutation — a delete, a reaction added or removed — and
   * put it on the wire with the event id the signature covers.
   *
   * A mutation is durable state asserted under a user's name, so the server
   * can act on a *proven* actor instead of a nick, and a receiving server can
   * check the claim itself rather than trusting the peer that relayed it.
   * Unsigned when there is no subject to name, no reproducible venue (a
   * bare-nick DM), or no key — and never signed at all against a server that
   * doesn't verify documents (see `SIGNING_CAP`).
   */
  private signedMutation(
    kind: 'delete' | 'react' | 'unreact',
    target: string,
    tags: Record<string, string>,
    subject?: string,
    emoji?: string,
  ): Promise<void> {
    return this.enqueueSend(() =>
      this.writeSignedMutation(kind, target, tags, subject, emoji),
    );
  }

  private async writeSignedMutation(
    kind: 'delete' | 'react' | 'unreact',
    target: string,
    tags: Record<string, string>,
    subject?: string,
    emoji?: string,
  ): Promise<void> {
    const signed =
      subject && this.ackedCaps.has(SIGNING_CAP)
        ? await this.signing.signMutation(kind, target, subject, emoji)
        : null;
    const wireTags = { ...tags };
    if (signed) {
      wireTags[signing.EVENT_ID_TAG] = signed.eventId;
      wireTags[signing.SIG_TAG] = signed.sigTag;
    }
    this.raw(format('TAGMSG', [target], wireTags));
  }

  /**
   * The signature tags for a message document, or an empty set when this send
   * goes unsigned.
   *
   * The signature covers the tags it rides with — the reply or edit reference
   * and the coordination tags — so they're read from the wire tags here, in
   * one place: a receiver rebuilds the document from those same tags, and a
   * reference the sender left out of the document reads as tampering.
   *
   * Nothing is signed against a server that never negotiated `SIGNING_CAP`:
   * it would strip our signature and re-sign the message itself, turning a
   * non-repudiable claim into its own attestation, and ignore the id we
   * minted while its tag rides on over federation.
   */
  private async signatureTags(
    target: string,
    body: string,
    tags: Record<string, string>,
  ): Promise<Record<string, string>> {
    if (!this.ackedCaps.has(SIGNING_CAP)) return {};
    const signed = await this.signing.signMessage(target, body, {
      reply: tags['+reply'] ?? tags['+draft/reply'],
      edit: tags['+draft/edit'],
      tags,
    });
    // Both tags, always together: the id is what the signature covers, and
    // the server adopts it as the message's msgid.
    return signed
      ? { [signing.EVENT_ID_TAG]: signed.eventId, [signing.SIG_TAG]: signed.sigTag }
      : {};
  }

  /**
   * Outbound sends that sign go out in the order they were called.
   *
   * Each send awaits its own signature, and signatures do not complete in the
   * order they were started — three sends fired back to back reach the wire
   * shuffled. That is invisible for independent messages and wrong for
   * dependent ones: a streaming reply edits the message it just sent, so an
   * edit overtaking a later edit leaves the reader looking at stale text for
   * good. Serializing the whole signed path costs a message's own signing
   * latency and nothing else — sends were already asynchronous.
   *
   * A task on this chain must never wait on another: `enqueue` is called by
   * the outermost signed operation only, and the helpers it calls write
   * directly.
   */
  private sendChain: Promise<unknown> = Promise.resolve();

  /**
   * Task events whose companion line is waiting on the server's word, one at
   * a time.
   *
   * Its own chain, not `sendChain`: a send waiting here holds the wire for as
   * long as the server takes to answer, and ordinary messages must not queue
   * behind that. One at a time because a `FAIL TAGMSG` names no event id —
   * the only thing that makes a refusal attributable is there being exactly
   * one send it could belong to.
   */
  private actAnswerChain: Promise<unknown> = Promise.resolve();

  /**
   * Resolves once this session's key registration has reached the wire.
   *
   * `null` whenever no registration is coming — a guest, a server that never
   * acked the capability, `autoMsgSig: false`. A send must never wait on a
   * registration that will never happen, so the absence is the release.
   *
   * The window this closes: the session key is generated asynchronously and
   * `MSGSIG` goes out when that resolves, which is after `001`. A client that
   * emitted the moment it was registered therefore raced its own key — going
   * out unsigned, or signed with a key the server had not been told about and
   * so could not resolve. The Rust SDK writes `MSGSIG` before draining the
   * commands it queued; this is the same ordering, expressed through the
   * chain every signed send already takes its turn on.
   */
  private msgSigReady: Promise<void> | null = null;
  private releaseMsgSigReady: (() => void) | null = null;

  /** Arm the gate: sends now wait for the key registration. */
  private awaitMsgSigRegistration(): void {
    this.releaseMsgSigReady?.();
    this.msgSigReady = new Promise<void>((resolve) => {
      this.releaseMsgSigReady = resolve;
    });
  }

  /** The id a line's signature covers: a message's `msgid`, a TAGMSG's event id. */
  private signedLineId(tags: Record<string, string>, isTagmsg: boolean): string | undefined {
    const eventId = tags[signing.EVENT_ID_TAG] ?? tags['freeq.at/eventid'];
    return (isTagmsg ? eventId || tags['msgid'] : tags['msgid'] || eventId) || undefined;
  }

  /**
   * The verdict a received line is delivered with, when this client checks
   * signatures: final when nothing needs fetching, else `pending`, with the
   * check started by `checkLater`.
   */
  private deliveredVerdict(tags: Record<string, string>, isTagmsg: boolean): Verdict | undefined {
    if (this.opts.checkLines === false) return undefined;
    return this.startingVerdict(tags, isTagmsg);
  }

  /** `deliveredVerdict` whatever `checkLines` says: where a line's check
   *  starts. A task's opener is checked with `checkLines` off too, for the
   *  referee its signature vouches for. */
  private startingVerdict(tags: Record<string, string>, isTagmsg: boolean): Verdict | undefined {
    if (!this.checker) return undefined;
    const sigTag = tags[signing.SIG_TAG] ?? tags['freeq.at/sig'];
    if (sigTag === undefined) return { state: 'unsigned' };
    const kid = sigTagKid(sigTag);
    if (kid === null) return { state: 'unverifiable' };
    if (!this.signedLineId(tags, isTagmsg)) return { state: 'unverifiable', kid };
    return { state: 'pending', kid };
  }

  /**
   * Finish a pending check off the receive path: `onSettled` gets the verdict
   * first, then `verdict` is emitted. Never awaited by the caller. A line in
   * an open batch other than `draft/multiline` (`batchId`, by default its
   * `batch` tag) is held on the batch and checked when it closes, against the
   * DM venue and the checker read at the time it was held; its verdict goes
   * out even when a reconnect has replaced the checker since. `announce`
   * false keeps it to `onSettled`: no `verdict` is emitted.
   */
  private checkLater(
    delivered: Verdict | undefined,
    line: { tags: Record<string, string>; target: string; body?: string; from?: string },
    onSettled?: (verdict: Verdict) => void,
    batchId: string | undefined = line.tags['batch'],
    held?: { ownDid: string | undefined; targetDid: string | undefined; checker: SignatureChecker },
    announce = true,
  ): void {
    const checker = held ? held.checker : this.checker;
    if (!checker || delivered?.state !== 'pending') return;
    const batch = batchId ? this.batches.get(batchId) : undefined;
    if (batch && batch.type !== 'draft/multiline') {
      // A DM's venue is built from both ends, and `disconnect()` clears the
      // session before it starts what a batch still holds; read them now.
      const at = {
        ownDid: this.sasl?.did ?? this._authDid ?? undefined,
        targetDid: this.didForNick(line.target),
        checker,
      };
      const sigTag = line.tags[signing.SIG_TAG] ?? line.tags['freeq.at/sig'];
      (batch.deferredChecks ??= []).push({
        did: line.tags['account'],
        kid: (sigTag && sigTagKid(sigTag)) || undefined,
        server: originServerDid(line.tags['+freeq.at/origin']) ?? undefined,
        start: () => this.checkLater(delivered, line, onSettled, '', at, announce),
      });
      return;
    }
    const id = this.signedLineId(line.tags, line.body === undefined)!;
    const ownDid = held ? held.ownDid : (this.sasl?.did ?? this._authDid ?? undefined);
    const targetDid = held ? held.targetDid : this.didForNick(line.target);
    void (async () => {
      let verdict: Verdict;
      try {
        const look = await firstLook({ ...line, ownDid, targetDid });
        verdict =
          look.kind === 'check'
            ? await checker.resolve(look.signed)
            : look.kind === 'unsigned'
              ? { state: 'unsigned' }
              : { state: 'unverifiable', kid: look.kid };
      } catch {
        verdict = { state: 'unverifiable', kid: delivered.kid };
      }
      // Learned before the verdict goes out, so a consumer that has the
      // verdict can rely on the pairing.
      const did = line.tags['account'];
      if (verdict.state === 'device' && line.from && did && isDid(did) && this.learn(line.from, did, true)) {
        this.emit('memberDid', line.from, did);
      }
      onSettled?.(verdict);
      if (announce && (held || this.checker === checker)) this.emit('verdict', id, verdict);
    })();
  }

  /**
   * Drop every open batch and start the checks each one holds. The batches
   * are removed before anything starts, so a second call starts nothing.
   * Emits neither `historyBatch` nor the held task events.
   */
  private endOpenBatches(): void {
    const open = [...this.batches.values()];
    this.batches.clear();
    for (const batch of open) {
      batch.actsSettled?.settle('cut');
      this.startDeferredChecks(batch);
    }
    this.actsEnded.settle();
  }

  /**
   * Start the checks held on a closed batch, once its signers' records are
   * prefetched in one request (see `KeyLookup.prefetch`), then the keys the
   * records did not answer in one more (`KeyLookup.prefetchKeys`). A relayed
   * line's key is asked under its peer server too, where the line's check
   * looks for it next. Off the receive path.
   */
  private startDeferredChecks(batch: Batch): void {
    const held = batch.deferredChecks;
    if (!held?.length) return;
    const lookup = this.opts.keyLookup;
    void (async () => {
      // A did:key signer's key is read from its DID: nothing to ask.
      const fromDid = await Promise.all(held.map((h) => (h.did && h.kid ? didKeyAnswer(h.did, h.kid) : null)));
      const asked = held.filter((_, at) => fromDid[at] === null);
      const dids = [...new Set(asked.map((h) => h.did).filter((d): d is string => !!d && isDid(d)))];
      const pairs: KeyPair[] = asked
        .filter((h) => !!h.did && isDid(h.did) && !!h.kid)
        .flatMap((h): KeyPair[] => [[h.did!, h.kid!], ...(h.server ? [[h.server, h.kid!, true] as KeyPair] : [])]);
      if (lookup && dids.length > 0) await lookup.prefetch(dids).catch(() => undefined);
      if (lookup && pairs.length > 0) await lookup.prefetchKeys(pairs).catch(() => undefined);
      for (const h of held) h.start();
    })();
  }

  /**
   * The stored device key, or a new one saved into the store when it is
   * empty; its base64url public key. A store that fails leaves this
   * connection on a fresh session key.
   */
  private async presentDeviceKey(): Promise<string | null> {
    const store = this.opts.deviceKeyStore!;
    this.pendingEnrollment = null;
    this.presentedDeviceKey = null;
    // Only the first connect of a client made right after a sign-in.
    const freshSignIn = this.opts.freshSignIn === true && !this.freshSignInUsed;
    this.freshSignInUsed = true;
    try {
      let stored = await store.load();
      if (stored && freshSignIn) stored = await this.replaceRetiredKey(store, stored);
      if (!stored) {
        const keyPair = (await crypto.subtle.generateKey('Ed25519', false, [
          'sign',
          'verify',
        ])) as CryptoKeyPair;
        stored = { keyPair, createdAt: new Date().toISOString() };
        await store.save(stored);
      }
      const pubkey = await this.signing.useKeyPair(stored.keyPair);
      this.presentedDeviceKey = stored.keyPair;
      // The e2ee pre-key bundle is signed with the device key too: once its
      // record is in the account's PDS, a room member can bind the bundle to
      // the DID without taking this server's word for it. An identity that
      // holds its own key (a did:key guest) signs with that instead.
      const did = this.sasl?.did;
      if (did && !this.opts.identitySigningKey) {
        e2ee.useBundleSigningKey(did, stored.keyPair).catch((e) =>
          log.warn('[e2ee] could not sign the pre-key bundle with the device key:', e),
        );
      }
      if (!stored.recordUri) this.pendingEnrollment = stored;
      else void this.relistIfVouched(stored);
      return pubkey;
    } catch (e) {
      log.warn('[freeq-sdk] device key unavailable, signing with a session key:', e);
      return this.signing.generateSigningKey();
    }
  }

  /**
   * A published key whose held answer is the origin server's was looked up
   * before its record was listed (a lookup made before it was published, or
   * one whose listing predates it). List the account once, so this client's
   * own lines read as published rather than vouched. Off the connect path;
   * never fails.
   */
  private async relistIfVouched(stored: StoredDeviceKey): Promise<void> {
    const lookup = this.opts.keyLookup;
    const did = this.sasl?.did;
    if (!lookup || !did) return;
    try {
      const raw = new Uint8Array(await crypto.subtle.exportKey('raw', stored.keyPair.publicKey));
      if (await lookup.holdsOriginAnswer(did, await signing.deriveKid(raw))) {
        await lookup.refreshAccount(did);
      }
    } catch {
      // The next connect checks again.
    }
  }

  /** Save the stored device key marked refused, when it is the key this
   *  connect presented; a session key the client fell back to leaves it as
   *  it is. A store that fails leaves it as it was. */
  private async markDeviceKeyRefused(): Promise<void> {
    const store = this.opts.deviceKeyStore;
    if (!store || this.presentedDeviceKey === null) return;
    try {
      const stored = await store.load();
      if (stored && !stored.refused && (await samePublicKey(stored.keyPair, this.presentedDeviceKey))) {
        await store.save({ ...stored, refused: true });
      }
    } catch (e) {
      log.warn('[freeq-sdk] could not mark the refused device key:', e);
    }
  }

  /**
   * Right after a new sign-in, replace a stored key with a new one, saved with
   * no record URI so this connect publishes it, when the server refused it as
   * expired or retired, when it is past its lifetime by its own date, or when
   * the account's records retired it or let it expire. Reading the records is
   * bounded, so a slow account provider cannot hold up signing; a failed read
   * keeps the stored key.
   */
  private async replaceRetiredKey(
    store: DeviceKeyStore,
    stored: StoredDeviceKey,
  ): Promise<StoredDeviceKey> {
    const replace = async (): Promise<StoredDeviceKey> => {
      if (store.replace) return store.replace();
      const keyPair = (await crypto.subtle.generateKey('Ed25519', false, [
        'sign',
        'verify',
      ])) as CryptoKeyPair;
      const replacement: StoredDeviceKey = { keyPair, createdAt: new Date().toISOString() };
      await store.save(replacement);
      return replacement;
    };
    // Refused by the server as expired or retired, or past its lifetime by its
    // own date: replaced without asking the account. The flag is what makes a
    // server with a shorter lifetime, or a clock ahead of this one, still
    // converge.
    if (stored.refused || pastKeyLifetime(stored.createdAt)) {
      try {
        return await replace();
      } catch (e) {
        log.warn('[freeq-sdk] could not replace the expired device key:', e);
        return stored;
      }
    }
    const did = this.sasl?.did;
    if (!did) return stored;
    // Records count only once their repository proof checks, through the
    // key lookup's cache.
    const lookup =
      this.opts.keyLookup ??
      new KeyLookup({ fetch: (target, init) => fetch(target, init), resolveDid: makeDidResolver() }, null, 0);
    // Whichever comes first decides: the check committing to a replacement,
    // or the sixty-second bound. A check that outlasts the bound changes
    // nothing after it, as the Rust SDK drops its check there.
    let decided = false;
    const check = async (): Promise<StoredDeviceKey> => {
      const raw = new Uint8Array(await crypto.subtle.exportKey('raw', stored.keyPair.publicKey));
      const kid = await signing.deriveKid(raw);
      // Listed afresh: the retirement may be newer than the listing held. Only
      // the records that can retire this key are proven.
      const records = await lookup.provenRetirementClosure(did, kid);
      const now = new Date();
      const retired = (await deviceKeyHistory(did, records)).some(
        (k) => k.kid === kid && retiredOrExpired(k, now),
      );
      // Retired, or expired by its record.
      if (!retired || decided) return stored;
      decided = true;
      return replace();
    };
    let timer: ReturnType<typeof setTimeout> | undefined;
    const giveUp = new Promise<StoredDeviceKey>((resolve) => {
      timer = setTimeout(() => {
        if (decided) return;
        decided = true;
        log.warn('[freeq-sdk] the account read outlasted sixty seconds; keeping the stored key');
        resolve(stored);
      }, 60_000);
    });
    try {
      return await Promise.race([check(), giveUp]);
    } catch (e) {
      log.warn('[freeq-sdk] device key records not read; keeping the stored key:', e);
      return stored;
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Publish a stored device key through the broker's `/enroll`, off the
   * connect path. 200 saves the record URI while the store still holds the
   * published key; 401 or 403 means the session lacks the permission,
   * reported once; anything else waits for the next connect.
   */
  private startEnrollment(pubkey: string): void {
    const stored = this.pendingEnrollment;
    this.pendingEnrollment = null;
    const { brokerUrl, brokerToken, deviceKeyStore: store, deviceLabel } = this.opts;
    const did = this.sasl?.did;
    if (!stored || !store || !brokerUrl || !brokerToken || !did) return;
    // A key past its lifetime would be refused as soon as it is published.
    if (pastKeyLifetime(stored.createdAt)) {
      log.warn('[freeq-sdk] device key past its lifetime; not published');
      return;
    }
    const epoch = this.enrollmentEpoch;
    void (async () => {
      try {
        const key = await recordKeyOf(stored.keyPair);
        const record = await buildDeviceRecord(key, did, stored.createdAt, deviceLabel);
        const resp = await fetch(`${brokerUrl}/enroll`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            broker_token: brokerToken,
            record,
            signer_public_key: key.publicKeyMultibase,
          }),
        });
        if (resp.status === 200) {
          const answer = (await resp.json()) as { uri?: unknown };
          if (typeof answer.uri === 'string') {
            // Read again: a refusal may have marked the key meanwhile, and a
            // key replaced meanwhile must not take this key's URI, or it
            // would read as published.
            let current: StoredDeviceKey | null = null;
            let read = true;
            try {
              current = await store.load();
            } catch (e) {
              read = false;
              log.warn('[freeq-sdk] published device key not read back:', e);
            }
            if (read) {
              if (current && (await samePublicKey(current.keyPair, stored.keyPair))) {
                try {
                  await store.save({ ...current, recordUri: answer.uri });
                } catch (e) {
                  log.warn('[freeq-sdk] published device key not saved:', e);
                }
              } else {
                log.warn('[freeq-sdk] device key replaced while it was published');
              }
            }
            // The key again, so the server reads the account as it does at
            // every connect and its copy, which readers are served, holds
            // this record. Only on the connection that presented the key:
            // on another one the stored key may have changed under us, and
            // a key the server refuses ends that connection's login.
            if (epoch === this.enrollmentEpoch) this.raw(`MSGSIG ${pubkey}`);
            // The listing taken at connect predates this record, and so may
            // the home server's copy. Our own lines are checked against it,
            // so the account is listed at the PDS now.
            await this.opts.keyLookup?.refreshAccount(did);
          }
        } else if (resp.status === 401 || resp.status === 403) {
          if (epoch === this.enrollmentEpoch) this.emit('signingKeyUnpublished');
        } else {
          log.warn(`[freeq-sdk] device key not published (${resp.status}); tried again next connect`);
        }
      } catch (e) {
        log.warn('[freeq-sdk] device key not published; tried again next connect:', e);
      }
    })();
  }

  /** Open the gate, whether or not a key actually materialized. */
  private msgSigRegistered(): void {
    this.releaseMsgSigReady?.();
    this.releaseMsgSigReady = null;
    this.msgSigReady = null;
  }

  private enqueueSend(run: () => Promise<void>): Promise<void> {
    // Read the gate when the turn comes up, not when it is taken: a send
    // queued before registration must honour the gate armed after it.
    const gated = async (): Promise<void> => {
      if (this.msgSigReady) await this.msgSigReady;
      return run();
    };
    const next = this.sendChain.then(gated, gated);
    // A failed send must not wedge every send after it.
    this.sendChain = next.catch(() => undefined);
    return next;
  }

  private signedPrivmsg(target: string, text: string, extraTags?: Record<string, string>): Promise<void> {
    return this.enqueueSend(() => this.writeSignedMessage('PRIVMSG', target, text, extraTags));
  }

  /**
   * A message on the wire, signed. `NOTICE` and `PRIVMSG` sign the same
   * document — the canonical binds who said what, where, and under which id,
   * and says nothing about which verb carried it.
   *
   * Writes immediately; ordering is the caller's, through `enqueueSend`.
   */
  private async writeSignedMessage(
    command: 'PRIVMSG' | 'NOTICE',
    target: string,
    text: string,
    extraTags?: Record<string, string>,
  ): Promise<void> {
    const tags: Record<string, string> = { ...extraTags };
    Object.assign(tags, await this.signatureTags(target, text, tags));
    if (Object.keys(tags).length > 0) {
      this.raw(format(command, [target, text], tags));
    } else {
      this.raw(`${command} ${target} :${text}`);
    }
  }

  private cacheEchoPlaintext(ciphertext: string, plaintext: string): void {
    this.echoPlaintextCache.set(ciphertext, { plaintext, ts: Date.now() });
    if (this.echoPlaintextCache.size > 100) {
      const now = Date.now();
      for (const [k, v] of this.echoPlaintextCache) {
        if (now - v.ts > 60_000) this.echoPlaintextCache.delete(k);
      }
    }
  }

  // ── draft/multiline helpers ──

  /**
   * Parse the cap params advertised as `draft/multiline=max-bytes=N,max-lines=M`.
   * Captures server policy so the chunker doesn't exceed it.
   */
  private parseMultilineCapParams(params: string): void {
    for (const part of params.split(',')) {
      const [k, v] = part.split('=');
      const n = Number(v);
      if (!Number.isFinite(n) || n <= 0) continue;
      if (k === 'max-bytes') this.multilineMaxBytes = n;
      else if (k === 'max-lines') this.multilineMaxLines = n;
    }
  }

  /** Mint a unique BATCH id for an outbound multiline send. */
  private mintBatchId(): string {
    this.nextBatchSeq = (this.nextBatchSeq + 1) & 0x7fffffff;
    return `ml${this.nextBatchSeq.toString(36)}${Math.floor(Math.random() * 1e6).toString(36)}`;
  }

  /**
   * Assemble the chunks of a closed `draft/multiline` batch per spec
   * concat rules: a chunk with `draft/multiline-concat` is joined to
   * the predecessor with no separator; otherwise joined with `\n`.
   */
  /**
   * Fold a replayed edit into its original inside a history batch, so
   * `historyBatch` hands the app a final transcript. The same for a
   * single-line edit and for a multi-line one whose nested batch closes
   * inside the history batch.
   */
  private foldReplayedEdit(
    batch: Batch,
    editOf: string,
    text: string,
    from: string,
    tags: Record<string, string>,
    isSelf: boolean,
  ): void {
    // Reactions attach to the msgid the user reacted to — usually
    // the latest edit id — so replay delivers them ON the edit row.
    // The collapse must carry them, or reactions on edited messages
    // vanish every reload.
    let editReactions: Map<string, Set<string>> | undefined;
    const reactionsTag = tags['+freeq.at/reactions'];
    if (reactionsTag) {
      editReactions = new Map();
      for (const part of reactionsTag.split(';')) {
        const [emoji, nicks] = part.split(':');
        if (emoji && nicks) {
          const set = editReactions.get(emoji) ?? new Set<string>();
          for (const n of nicks.split(',')) if (n) set.add(n);
          editReactions.set(emoji, set);
        }
      }
    }
    // The newest revision decides: a finished stream's last edit carries no
    // streaming tag, so the row it folds into stops streaming.
    const isStreaming = tags['+freeq.at/streaming'] === '1';
    const idx = batch.messages.findIndex(
      (m) => m.id === editOf || m.editOf === editOf,
    );
    if (idx >= 0) {
      const prev = batch.messages[idx];
      const mergedReactions = editReactions
        ? new Map([...(prev.reactions ?? new Map()), ...editReactions])
        : prev.reactions;
      batch.messages[idx] = {
        ...prev,
        text,
        // The id does NOT move to the edit's. A message keeps the id
        // it was born with, so anything holding a reference to it —
        // a reaction, a pending delete, a reply — still resolves.
        editOf: prev.editOf ?? editOf,
        isStreaming,
        ...(mergedReactions ? { reactions: mergedReactions } : {}),
      };
      return;
    }
    // Original row absent from this batch window — deliver the
    // edit as its own row rather than losing the content, keyed by
    // the message's identity rather than this revision's wire id.
    batch.messages.push({
      id: editOf,
      from,
      text,
      timestamp: tags['time'] ? new Date(tags['time']) : new Date(),
      tags,
      isSelf,
      editOf,
      isStreaming,
      ...(editReactions ? { reactions: editReactions } : {}),
    });
  }

  private assembleMultiline(lines: Array<{ body: string; concat: boolean }>): string {
    let result = '';
    for (let i = 0; i < lines.length; i++) {
      const { body, concat } = lines[i];
      if (i > 0 && !concat) result += '\n';
      result += body;
    }
    return result;
  }

  /**
   * Emit a `draft/multiline` BATCH on the wire. `chunks` are already
   * sized to fit in a PRIVMSG line. `openerTags` go on the BATCH opener
   * (e.g. commit-reveal client-tags); `+encrypted` rides on each chunk.
   * Returns the BATCH id used.
   */
  private emitMultilineBatch(
    target: string,
    chunks: Array<{ body: string; concat: boolean }>,
    openerTags: Record<string, string> = {},
    perChunkTags: Record<string, string> = {},
  ): string {
    const batchId = this.mintBatchId();
    this.raw(format('BATCH', [`+${batchId}`, 'draft/multiline', target], openerTags));
    for (const c of chunks) {
      const tags: Record<string, string> = { ...perChunkTags, batch: batchId };
      if (c.concat) tags['draft/multiline-concat'] = '';
      this.raw(format('PRIVMSG', [target, c.body], tags));
    }
    this.raw(format('BATCH', [`-${batchId}`]));
    return batchId;
  }

  /**
   * Close-time handler for an assembled `draft/multiline` batch.
   * Concatenates the chunks per spec rules, decrypts if the assembled
   * body is ENC1/ENC3, builds a synthetic `Message` carrying the
   * opener's identity (msgid, time, sender, etc.), and either emits it
   * as a top-level `message` event or pushes it into the parent batch
   * if the multiline was nested (e.g. inside a CHATHISTORY batch).
   */
  private async dispatchAssembledMultiline(batch: Batch): Promise<void> {
    const lines = batch.multilineLines ?? [];
    const openerTags = batch.openerTags ?? {};
    const from = batch.openerFrom ?? '';
    const target = batch.target;
    const isChannel = target.startsWith('#') || target.startsWith('&');
    const isSelf = this.isSelfSender(from, openerTags);
    const openerVerdict = this.deliveredVerdict(openerTags, false);
    if (!isSelf) this.rememberSenderDid(from, openerTags, openerVerdict);
    // DM thread key = the peer's canonical DID when known (else the nick):
    // our own echo is keyed by the wire target, an incoming DM by the sender,
    // and both collapse to the same DID so a conversation is never split.
    const bufName = isChannel ? target : this.dmKey(isSelf ? target : from);

    const wireText = this.assembleMultiline(lines);
    // The signature covers the assembled wire body and the opener's tags.
    const verdict = openerVerdict;
    const wireLine = { tags: openerTags, target, body: wireText, from: isSelf ? undefined : from };

    // Decryption — match the single-PRIVMSG path's logic exactly,
    // but applied to the assembled body so ciphertext-chunked E2EE
    // messages decrypt in one shot.
    let displayText = wireText;
    let isEncryptedMsg = false;

    const cachedPlain = this.echoPlaintextCache.get(wireText);
    // App-owned cipher first (instant rooms): computed once, then it either
    // claims the body or steps aside for the ENC1/DM branches below.
    const cipherPlain = isChannel && !(cachedPlain && isSelf)
      ? await this.decryptViaChannelCipher(target, wireText)
      : undefined;
    if (cachedPlain && isSelf) {
      displayText = cachedPlain.plaintext;
      isEncryptedMsg = true;
      this.echoPlaintextCache.delete(wireText);
    } else if (cipherPlain !== undefined) {
      if (cipherPlain !== null) { displayText = cipherPlain; isEncryptedMsg = true; }
      else { displayText = '[encrypted message]'; isEncryptedMsg = true; }
    } else if (e2ee.isENC1(wireText) && isChannel) {
      const plain = await e2ee.decryptChannel(target, wireText);
      if (plain !== null) { displayText = plain; isEncryptedMsg = true; }
      else { displayText = '[encrypted message]'; isEncryptedMsg = true; }
    } else if (e2ee.isEncrypted(wireText) && !isChannel && !isSelf) {
      const remoteDid = this.didForNick(from);
      if (remoteDid) {
        const plain = await e2ee.decryptMessage(remoteDid, wireText, this.serverOrigin);
        if (plain !== null) { displayText = plain; isEncryptedMsg = true; }
        else { displayText = '[encrypted DM — could not decrypt]'; isEncryptedMsg = true; }
      } else {
        displayText = '[encrypted DM — unknown sender identity]'; isEncryptedMsg = true;
      }
    } else if (e2ee.isEncrypted(wireText) && !isChannel && isSelf) {
      displayText = '[encrypted message]'; isEncryptedMsg = true;
    }
    if (openerTags['+encrypted']) isEncryptedMsg = true;

    const isAction = displayText.startsWith('\x01ACTION ') && displayText.endsWith('\x01');
    if (isAction) displayText = displayText.slice(8, -1);

    const message: Message = {
      id: openerTags['msgid'] || crypto.randomUUID(),
      from,
      text: displayText,
      timestamp: openerTags['time'] ? new Date(openerTags['time']) : new Date(),
      tags: openerTags,
      isAction,
      isSelf,
      replyTo: openerTags['+reply'],
      encrypted: isEncryptedMsg,
      isStreaming: openerTags['+freeq.at/streaming'] === '1',
      ...(verdict ? { verdict } : {}),
    };
    // The opener's tags carry no `batch`; a nested message is checked with its parent batch.
    this.checkLater(verdict, wireLine, (settled) => {
      message.verdict = settled;
    }, batch.parentBatchId);

    // Persisted reactions from CHATHISTORY replay (multiline-nested case)
    const reactionsTag = openerTags['+freeq.at/reactions'];
    if (reactionsTag && message.id) {
      for (const part of reactionsTag.split(';')) {
        const [emoji, nicks] = part.split(':');
        if (emoji && nicks) {
          for (const n of nicks.split(',')) {
            if (n) {
              message.reactions = message.reactions || new Map();
              const set = message.reactions.get(emoji) || new Set();
              set.add(n);
              message.reactions.set(emoji, set);
            }
          }
        }
      }
    }

    // Edits ride through `messageEdited` regardless of how they arrived —
    // except a replayed one, nested in a history batch, which folds into its
    // original there exactly as a single-line replayed edit does.
    if (openerTags['+draft/edit']) {
      const parent = batch.parentBatchId ? this.batches.get(batch.parentBatchId) : undefined;
      if (parent) {
        this.foldReplayedEdit(parent, openerTags['+draft/edit'], displayText, from, openerTags, isSelf);
        return;
      }
      const isStreaming = openerTags['+freeq.at/streaming'] === '1';
      this.emit(
        'messageEdited',
        bufName,
        openerTags['+draft/edit'],
        displayText,
        openerTags['msgid'],
        isStreaming,
        from,
        openerTags['account'],
        openerTags,
      );
      return;
    }

    // A multiline companion carrying event tags is a rendering of its event,
    // not the event: the TAGMSG already fired `coordinationEvent`.

    // If this batch was nested inside a parent (CHATHISTORY most likely),
    // push the assembled message into the parent's message list instead
    // of emitting it as a top-level event.
    if (batch.parentBatchId) {
      const parent = this.batches.get(batch.parentBatchId);
      if (parent) {
        parent.messages.push(message);
        return;
      }
    }

    this.emit('message', bufName, message);

    const isMention = !message.isSelf && displayText.toLowerCase().includes(this._nick.toLowerCase());
    const isDM = !isChannel && !message.isSelf;
    if (isMention || isDM) {
      this.emit('systemMessage', '__mention__', JSON.stringify({
        channel: bufName, from, text: displayText, isDM, isMention,
      }));
    }
  }

  /**
   * Chunk a body into lines respecting `max-bytes` per chunk and the
   * `max-lines` per batch ceiling. Two strategies:
   *
   *   - `concatChunks=false`: chunk on `\n` boundaries; each source line
   *     becomes one chunk (no `draft/multiline-concat`). If a single
   *     source line exceeds the byte budget it is hard-split with concat
   *     so the assembled body is byte-identical.
   *   - `concatChunks=true`: chunk on byte boundaries only (used for
   *     ciphertext-chunking E2EE messages — there are no logical line
   *     breaks to honor).
   */
  private chunkMultilineBody(
    body: string,
    perChunkBudget: number,
    concatChunks: boolean,
  ): Array<{ body: string; concat: boolean }> {
    const out: Array<{ body: string; concat: boolean }> = [];
    // Split one logical piece (a source line, or the whole body in
    // concat mode) into byte-sized chunks. The first piece inherits the
    // caller's `firstConcat`; later pieces of the SAME source line are
    // concat=true so reassembly re-fuses them with no separator.
    const pushSplit = (s: string, firstConcat: boolean) => {
      let pos = 0;
      while (pos < s.length) {
        const take = Math.min(perChunkBudget, s.length - pos);
        out.push({ body: s.slice(pos, pos + take), concat: pos === 0 ? firstConcat : true });
        pos += take;
      }
    };
    if (concatChunks) {
      // Ciphertext-style: one logical blob; every wire chunk fuses with
      // no separator on reassembly. First piece's concat is irrelevant
      // (no predecessor); leave it `false`.
      pushSplit(body, false);
      return out;
    }
    // Plaintext multiline: split on `\n`. Each source line opens a new
    // chunk with concat=false so reassembly inserts the `\n` back.
    for (const sourceLine of body.split('\n')) {
      // An empty source line (a blank line / paragraph break) must still
      // emit a chunk. `pushSplit('')` produces nothing, which would drop
      // the blank line on reassembly — breaking byte-exact round-trip:
      // rendering loses paragraph spacing, and commit-reveal hashes over
      // the original (blank lines intact) no longer match the reassembled
      // reveal body. Emit an explicit empty, non-concat chunk so assembly
      // re-inserts the `\n`.
      if (sourceLine.length === 0) {
        out.push({ body: '', concat: false });
      } else {
        pushSplit(sourceLine, false);
      }
    }
    return out;
  }

  /**
   * Partition already-sized chunk lines into batches that each respect
   * the server's `max-lines` and `max-bytes` ceilings. A message that
   * doesn't fit one batch becomes several — each emitted as its own
   * BATCH (its own logical message), rather than collapsed into a single
   * oversized line the server would truncate.
   *
   * Group boundaries fall only on a real line start (`concat === false`)
   * so a hard-split source line (its continuations carry `concat`) is
   * never severed across two messages. Byte accounting uses string
   * `.length`, matching the rest of the multiline sizing (`perChunkBudget`,
   * the `max-bytes` guard) — exact for the ASCII-heavy pastes this fixes.
   */
  private groupChunksIntoBatches(
    chunks: Array<{ body: string; concat: boolean }>,
  ): Array<Array<{ body: string; concat: boolean }>> {
    const groups: Array<Array<{ body: string; concat: boolean }>> = [];
    let cur: Array<{ body: string; concat: boolean }> = [];
    let curLen = 0;
    for (const c of chunks) {
      const sep = cur.length > 0 && !c.concat ? 1 : 0; // '\n' re-added on assembly
      const startsNewBatch =
        cur.length > 0 &&
        !c.concat &&
        (cur.length + 1 > this.multilineMaxLines ||
          curLen + sep + c.body.length > this.multilineMaxBytes);
      if (startsNewBatch) {
        groups.push(cur);
        cur = [];
        curLen = 0;
      }
      curLen += (cur.length > 0 && !c.concat ? 1 : 0) + c.body.length;
      cur.push(c);
    }
    if (cur.length) groups.push(cur);
    return groups;
  }

  private async handleLine(rawLine: string): Promise<void> {
    const msg = parse(rawLine);
    const from = prefixNick(msg.prefix);

    this.emit('raw', rawLine, msg);

    switch (msg.command) {
      case 'CAP':
        this.handleCap(msg);
        break;

      case 'AUTHENTICATE':
        await this.handleAuthenticate(msg);
        break;

      case '900':
        this._authDid = this.sasl?.did ?? null;
        this.emit('authenticated', this._authDid || '', msg.params[msg.params.length - 1]);
        if (this._authDid) {
          prefetchProfiles([this._authDid]);
          e2ee.initialize(this._authDid, this.serverOrigin, { signingKey: this.opts.identitySigningKey }).catch((e) =>
            log.warn('[e2ee] Init failed:', e)
          );
        }
        break;

      case '903':
        // Auto-mint a per-session ed25519 signing key and register it via
        // MSGSIG. Some consumers (Node-side bots, agents that already hold
        // their own signing key) want to skip this; opt out via
        // FreeqClientOptions.autoMsgSig=false.
        //
        // Only where the key can be used: a server that never negotiated the
        // signing cap cannot verify a client document, so registering with it
        // files a public key it will never read — and the command itself is
        // one an older server has no reason to know, which is exactly what
        // capability gating exists to avoid saying. Cap negotiation is settled
        // by the time authentication succeeds, so the answer is known here.
        if (this.sasl?.did && this.opts.autoMsgSig !== false && this.ackedCaps.has(SIGNING_CAP)) {
          this.signing.setSigningDid(this.sasl.did);
          // Minted here, REGISTERED on 001. MSGSIG sent before registration
          // completes is discarded by the server (`if !conn.registered`),
          // which left the key unregistered and every "client-signed"
          // message silently server-signed instead.
          this.pendingMsgSig = this.opts.deviceKeyStore
            ? this.presentDeviceKey()
            : this.signing.generateSigningKey();
          // From here until MSGSIG is on the wire, a signing send waits.
          this.awaitMsgSigRegistration();
        }
        this.raw('CAP END');
        break;

      case '904': {
        // SASL failed. The user expected to be authenticated, but our
        // credentials (often a token that went stale during an idle
        // reconnect) didn't validate. The server will now finish IRC
        // registration and force-rename us to GuestNNNNN since the nick
        // is registered to a DID we can't prove ownership of.
        //
        // We MUST NOT silently let registration complete as a guest:
        // the user would post messages under the guest identity while
        // the UI still shows them as authenticated. Drop the dead
        // credentials and intentionally tear the socket down so the
        // app can re-auth (or explicitly choose guest mode) instead of
        // racing the next reconnect with the same dead token.
        // A FAIL before it on this socket has already decided (the FAIL arm).
        if (this._saslFailed) break;
        const reason = msg.params[msg.params.length - 1] || 'SASL failed';
        // Whether this connection asked to authenticate at all, the same
        // test the cap negotiation uses: a bot signs with a signer and no
        // token, and reading only the token sent it on to register as a
        // guest after its access had been withdrawn.
        const hadSaslAttempt = this.hasSaslCredentials;
        if (hadSaslAttempt) {
          // Refuse to register as a guest on a connection where SASL
          // was requested. _saslFailed is marked before the app hears,
          // so any in-flight 001 from the server (the WS may still
          // deliver buffered lines for a moment after close) and
          // anything a listener sends are dropped; then the socket is
          // torn down so the next user action is an explicit re-auth.
          this.failSignIn(reason);
        } else {
          this.sasl = null;
          this._authDid = null;
          this._apiBearer = null;
          this.emit('authError', reason);
          // Mirror the wire identity to the app: did is now empty.
          this.emit('authenticated', '', reason);
          this.raw('CAP END');
        }
        break;
      }

      case 'PING':
        this.raw(`PONG :${msg.params[0] || ''}`);
        break;

      case 'ERROR': {
        const reason = msg.params[0] || '';
        this.emit('error', reason);
        if (reason.includes('same identity reconnected')) {
          this.transport?.disconnect();
        }
        break;
      }

      case '001': {
        const serverNick = msg.params[0] || this._nick;
        // If SASL failed on this socket, suppress any in-flight 001
        // from the server. We've already torn the socket down; do not
        // let the app think we registered as the assigned Guest nick.
        if (this._saslFailed) break;
        // The server has let this connection in, so the wait between
        // reconnects starts again from 1 s.
        this.transport?.resetBackoff();
        this.guestFallbackCount = 0;
        this._nick = serverNick;
        this._registered = true;
        this._serverName = msg.prefix || null;
        this._welcomed = true;
        this._hadSession = true;
        this._awaitingWelcome = false;
        this.clearNickResume();
        this.emit('registered', this._nick);
        this.emit('nickChanged', this._nick);

        // Register the session signing key now that the server will accept it.
        if (this.pendingMsgSig) {
          const pending = this.pendingMsgSig;
          this.pendingMsgSig = null;
          pending.then(
            (pubkey) => {
              if (pubkey) this.raw(`MSGSIG ${pubkey}`);
              // Released either way: a key this platform could not generate
              // is a reason to send unsigned, never a reason to stop sending.
              this.msgSigRegistered();
              if (pubkey) this.startEnrollment(pubkey);
            },
            () => this.msgSigRegistered(),
          );
        }

        const toJoin = this.autoJoinChannels.length > 0
          ? this.autoJoinChannels
          : (this.sasl?.did ? [] : (this._joinedChannels.size > 0 ? [...this._joinedChannels] : [GUEST_DEFAULT_CHANNEL]));
        if (!this.sasl?.did && toJoin.length === 0) toJoin.push(GUEST_DEFAULT_CHANNEL);
        for (const ch of toJoin) {
          if (ch.trim()) this.raw(`JOIN ${ch.trim()}`);
        }
        // Deliberately NOT cleared. Configured channels are configuration, not
        // a one-shot: an authenticated client used to join nothing on every
        // reconnect and lean entirely on the server's auto-rejoin of saved
        // channels. That is one dependency too many — a ghost reclaim
        // suppresses the auto-rejoin ("suppressing quit/join churn") and
        // restores the ghost's set instead, so a ghost that had joined nothing
        // propagates emptiness forward and the client stays in no channels
        // through every later restart. Re-sending JOIN is cheap and idempotent;
        // being silently in zero channels is not.
        //
        // Guests keep the old behaviour of falling back to whatever they were
        // in, because they have no server-side saved set to rejoin.
        if (this.sasl?.did) this.requestHistoryTargets();
        // Re-assert AWAY across reconnects so the server stops thinking
        // we're present. We deliberately re-send even on the first 001
        // if _currentAway was set earlier; it's a no-op if we weren't
        // away.
        if (this._currentAway !== null) {
          this.raw(`AWAY :${this._currentAway}`);
        }
        this.emit('ready');
        break;
      }

      case '433': {
        // 433 ERR_NICKNAMEINUSE.
        // Once registered, a 433 answers a NICK change we asked for: the
        // server kept our current nick, and so do we. The collision policy
        // is for getting IN — applying it here renamed a registered client
        // to `<current>_` because the name it asked for was taken.
        if (this._welcomed) {
          this.emit('nickInUse', msg.params[1] ?? '');
          break;
        }
        // On an automatic reconnect the nick in use is usually our own,
        // still held by the previous session the server hasn't reaped yet.
        // Ask for it again on a short backoff before renaming ourselves —
        // for a guest, a rename is a change of identity.
        if (this.shouldResumeNick()) {
          const delay = GUEST_NICK_RESUME_DELAYS_MS[this._nickResumeAttempts];
          this._nickResumeAttempts++;
          this._nickResumeTimer = setTimeout(() => {
            this._nickResumeTimer = null;
            this.raw(`NICK ${this._nick}`);
          }, delay);
          break;
        }
        // Retries exhausted (or not a reconnect): apply onNickCollision policy.
        const policy = this.opts.onNickCollision ?? 'auto-suffix';
        if (policy === 'refuse') {
          this.emit('authError', `nick '${this._nick}' is already taken`);
          this.stopTransport();
        } else if (policy === 'random-suffix') {
          const MAX_RETRIES = 3;
          if (this._nickCollisionRetries >= MAX_RETRIES) {
            this.emit('authError', `exhausted ${MAX_RETRIES} nick collision retries for '${this.opts.nick}'`);
            this.stopTransport();
            break;
          }
          this._nickCollisionRetries++;
          const suffix = Math.floor(1000 + Math.random() * 9000).toString();
          this._nick = `${this.opts.nick}-${suffix}`;
          this.raw(`NICK ${this._nick}`);
        } else {
          // auto-suffix (legacy default): append `_` and retry.
          this._nick += '_';
          this.raw(`NICK ${this._nick}`);
        }
        break;
      }

      case 'NICK': {
        const newNick = msg.params[0];
        if (from.toLowerCase() === this._nick.toLowerCase()) {
          this._nick = newNick;
          this.emit('nickChanged', this._nick);
        }
        this.emit('userRenamed', from, newNick);
        break;
      }

      case 'JOIN': {
        const channel = msg.params[0];
        const account = msg.params[1];
        const isSelf = from.toLowerCase() === this._nick.toLowerCase();
        if (isSelf) {
          this._joinedChannels.add(channel.toLowerCase());
          this.emit('channelJoined', channel);
          this.emit('membersCleared', channel);
          this.fetchPins(channel);
        }
        const joinDid = account && account !== '*' ? account : undefined;
        const actorClass = (msg.tags?.['freeq.at/actor-class'] || msg.tags?.['+freeq.at/actor-class']) as Member['actorClass'] | undefined;
        this.emit('memberJoined', channel, { nick: from, did: joinDid, actorClass });
        if (joinDid) {
          prefetchProfiles([joinDid]);
          // Populate internal nick↔DID cache (account-notify tag carries DID).
          // The server's word, not a signature: unverified.
          this.learn(from, joinDid, false);
        }
        // Spawned-agent broadcast (`+freeq.at/parent=<nick>` indicates
        // a child agent joining the channel; see server connection/mod.rs
        // SPAWN handler).
        const parent = msg.tags['+freeq.at/parent'];
        if (parent) {
          this.emit('agentSpawned', {
            parentNick: parent,
            childNick: from,
            channel,
            capabilities: [],
            ttlSeconds: undefined,
            taskRef: undefined,
          });
        }
        this.emit('systemMessage', channel, `${from} joined`);
        break;
      }

      case 'PART': {
        const channel = msg.params[0];
        if (from.toLowerCase() === this._nick.toLowerCase()) {
          this._joinedChannels.delete(channel.toLowerCase());
          this.emit('channelLeft', channel);
        } else {
          this.emit('memberLeft', channel, from);
          this.emit('systemMessage', channel, `${from} left`);
        }
        break;
      }

      case 'QUIT': {
        const reason = msg.params[0] || '';
        this.emit('userQuit', from, reason);
        // Spawned-child despawn pattern: hostmask is `*!spawn@freeq/spawn*`
        // when the server tears down a TTL'd or explicitly despawned
        // child agent. Mirror to `agentDespawned`.
        if (msg.prefix.includes('!spawn@freeq/spawn')) {
          this.emit('agentDespawned', { nick: from, reason: reason || undefined });
        }
        // Forget the nick→DID binding: a released nick can be recycled by
        // someone else, and addressing must never follow a stale one. Keep
        // did→nick — a DID is permanent and that direction is display-only,
        // so an offline peer still shows a name instead of a raw did:… string
        // (a rename overwrites it on the next JOIN/WHOIS).
        this._nickToDid.delete(from.toLowerCase());
        break;
      }

      case 'KICK': {
        const channel = msg.params[0];
        const kicked = msg.params[1];
        const reason = msg.params[2] || '';
        if (kicked.toLowerCase() === this._nick.toLowerCase()) {
          this._joinedChannels.delete(channel.toLowerCase());
          this.emit('channelLeft', channel);
          this.emit('systemMessage', 'server', `Kicked from ${channel} by ${from}: ${reason}`);
        } else {
          this.emit('userKicked', channel, kicked, from, reason);
          this.emit('systemMessage', channel, `${kicked} kicked by ${from}${reason ? `: ${reason}` : ''}`);
        }
        break;
      }

      case 'PRIVMSG': {
        // Counted before anything below can merge, drop or throw.
        this.countHistoryRow(msg.tags['batch']);
        const target = msg.params[0];
        const text = msg.params[1] || '';
        const isAction = text.startsWith('\x01ACTION ') && text.endsWith('\x01');
        const isChannel = target.startsWith('#') || target.startsWith('&');
        const isSelf = this.isSelfSender(from, msg.tags);
        const privmsgVerdict = this.deliveredVerdict(msg.tags, false);
        if (!isSelf) this.rememberSenderDid(from, msg.tags, privmsgVerdict);
        // DM thread key = the peer's canonical DID when known (else the nick):
        // our own echo is keyed by the wire target, an incoming DM by the
        // sender, and both collapse to the same DID so a conversation is
        // never split.
        const bufName = isChannel ? target : this.dmKey(isSelf ? target : from);

        // If this PRIVMSG is a chunk of an open `draft/multiline` batch,
        // accumulate it raw and defer ALL processing (decryption,
        // coordination events, reactions, message emission) until the
        // BATCH closer fires. Decrypting per-chunk would fail for
        // ciphertext-chunked E2EE messages — each fragment is a slice
        // of one AES-GCM ciphertext and only the assembled blob decrypts.
        const inboundBatchId = msg.tags['batch'];
        if (inboundBatchId) {
          const batch = this.batches.get(inboundBatchId);
          if (batch && batch.type === 'draft/multiline') {
            batch.multilineLines = batch.multilineLines || [];
            batch.multilineLines.push({
              body: text,
              // Per IRCv3 multiline + the freeq server, the concat tag is
              // `draft/multiline-concat` (no `+` client-tag prefix — the server
              // processes it). Reading `+draft/...` here silently lost concat
              // on any line >6400B, injecting a raw \n at the split boundary.
              concat: 'draft/multiline-concat' in msg.tags,
            });
            break;
          }
        }

        // A PRIVMSG carrying event tags is the event's human-readable
        // companion — a rendering, not the event. The TAGMSG is the event
        // and the only thing that fires `coordinationEvent`; this fires the
        // regular `message` event below so the text renders normally.

        // Checked over the wire body, before decryption or the legacy
        // newline rewrite.
        const verdict = privmsgVerdict;
        const wireLine = { tags: msg.tags, target, body: text, from: isSelf ? undefined : from };

        let displayText = isAction ? text.slice(8, -1) : text;
        let isEncryptedMsg = false;

        const cachedPlain = this.echoPlaintextCache.get(text);
        // App-owned cipher first (instant rooms). This is also the
        // CHATHISTORY replay path: a replayed PRIVMSG carries a `batch`
        // tag and lands in `batch.messages` below, already decrypted.
        const cipherPlain = isChannel && !(cachedPlain && isSelf)
          ? await this.decryptViaChannelCipher(target, text)
          : undefined;
        if (cachedPlain && isSelf) {
          displayText = cachedPlain.plaintext;
          isEncryptedMsg = true;
          this.echoPlaintextCache.delete(text);
        } else if (cipherPlain !== undefined) {
          if (cipherPlain !== null) { displayText = cipherPlain; isEncryptedMsg = true; }
          else { displayText = '[encrypted message]'; isEncryptedMsg = true; }
        } else if (e2ee.isENC1(text) && isChannel) {
          const plain = await e2ee.decryptChannel(target, text);
          if (plain !== null) { displayText = plain; isEncryptedMsg = true; }
          else { displayText = '[encrypted message]'; isEncryptedMsg = true; }
        } else if (e2ee.isEncrypted(text) && !isChannel && !isSelf) {
          const remoteDid = this.didForNick(from);
          if (remoteDid) {
            const plain = await e2ee.decryptMessage(remoteDid, text, this.serverOrigin);
            if (plain !== null) { displayText = plain; isEncryptedMsg = true; }
            else { displayText = '[encrypted DM — could not decrypt]'; isEncryptedMsg = true; }
          } else {
            displayText = '[encrypted DM — unknown sender identity]'; isEncryptedMsg = true;
          }
        } else if (e2ee.isEncrypted(text) && !isChannel && isSelf) {
          displayText = '[encrypted message]'; isEncryptedMsg = true;
        }
        if (msg.tags['+encrypted']) isEncryptedMsg = true;

        // `+freeq.at/multiline` is a freeq-specific tag that encodes
        // `\n` as the literal two chars `\\n` in a single PRIVMSG.
        // Normalize so consumers always see real `\n`.
        if ('+freeq.at/multiline' in msg.tags) {
          displayText = displayText.replace(/\\n/g, '\n');
        }

        // Edits dispatch as a dedicated event AFTER decrypt so that
        // E2EE edits arrive with plaintext, not raw ciphertext. (Prior
        // bug: edit branched before the decrypt block, so receivers
        // saw `ENC1:…` in place of the edited body.)
        const editOf = msg.tags['+draft/edit'];
        if (editOf) {
          // A replayed edit inside a CHATHISTORY batch collapses into the
          // batch itself, so `historyBatch` hands the app a final
          // transcript. Emitting mid-batch raced the batch delivery: the
          // app's store had nothing to apply the edit to yet (fresh
          // session) and dropped it — or, in older builds, rendered the
          // edit as a stacked duplicate row. `editOf` is anchored to the
          // ROOT of an edit chain so chained edits keep matching.
          const editBatchId = msg.tags['batch'];
          const editBatch = editBatchId ? this.batches.get(editBatchId) : undefined;
          if (editBatch && editBatch.type !== 'draft/multiline') {
            this.foldReplayedEdit(editBatch, editOf, displayText, from, msg.tags, isSelf);
            break;
          }
          const isStreaming = msg.tags['+freeq.at/streaming'] === '1';
          this.emit('messageEdited', bufName, editOf, displayText, msg.tags['msgid'], isStreaming, from, msg.tags['account'], msg.tags);
          this.checkLater(verdict, wireLine);
          break;
        }

        const message: Message = {
          id: msg.tags['msgid'] || crypto.randomUUID(),
          from,
          text: displayText,
          timestamp: msg.tags['time'] ? new Date(msg.tags['time']) : new Date(),
          tags: msg.tags,
          isAction,
          isSelf,
          replyTo: msg.tags['+reply'],
          encrypted: isEncryptedMsg,
          isStreaming: msg.tags['+freeq.at/streaming'] === '1',
          ...(verdict ? { verdict } : {}),
        };
        // Settles after this line is out: the check only resolves after an await.
        this.checkLater(verdict, wireLine, (settled) => {
          message.verdict = settled;
        });

        // Parse persisted reactions from CHATHISTORY
        const reactionsTag = msg.tags['+freeq.at/reactions'];
        if (reactionsTag && message.id) {
          for (const part of reactionsTag.split(';')) {
            const [emoji, nicks] = part.split(':');
            if (emoji && nicks) {
              for (const n of nicks.split(',')) {
                if (n) {
                  message.reactions = message.reactions || new Map();
                  const set = message.reactions.get(emoji) || new Set();
                  set.add(n);
                  message.reactions.set(emoji, set);
                }
              }
            }
          }
        }

        // Background WHOIS for DM partners
        if (!isChannel && !isSelf && !this.didForNick(from) && !this.backgroundWhois.has(from.toLowerCase()) && this.backgroundWhois.size < 500) {
          this.backgroundWhois.add(from.toLowerCase());
          this.raw(`WHOIS ${from}`);
        }

        // Check if this message belongs to a batch
        const batchId = msg.tags['batch'];
        if (batchId) {
          const batch = this.batches.get(batchId);
          if (batch) {
            batch.messages.push(message);
            break;
          }
          // A line naming a batch we never saw opened is still a replay: the
          // envelope was missed, not the line. It goes over as history, which
          // the app files by time, rather than as something just said.
          this.emit('historyBatch', bufName, [message], undefined, 1);
          break;
        }

        this.emit('message', bufName, message);

        // Mention detection
        const isMention = !message.isSelf && text.toLowerCase().includes(this._nick.toLowerCase());
        const isDM = !isChannel && !message.isSelf;
        if (isMention || isDM) {
          // Emitted so the app can show notifications / increment badges
          this.emit('systemMessage', '__mention__', JSON.stringify({ channel: bufName, from, text, isDM, isMention }));
        }
        break;
      }

      case 'FAIL': {
        // A refused CHATHISTORY is answered by this line and by no batch, so
        // the request it refuses has to leave the queue here or the queue for
        // that target stays one behind for the rest of the connection and
        // every later batch is labelled with the request before it.
        if (msg.params[0] === 'CHATHISTORY') this.dropRefusedHistoryRequest(msg.params);
        // The server's verdict on this client being let in (refusal.ts).
        const refusal = refusalOf(msg.params);
        if (refusal?.kind === 'signingKey') {
          // This device's key is refused, expired or retired: no reconnect
          // will get in with it. The socket is detached at once, so the
          // server's close finds nothing to reconnect from however long the
          // store takes; the stored key is marked before the app hears, so
          // the next fresh sign-in replaces it; the drop is reported after
          // the verdict, as for the other two.
          this.transport?.detach();
          this.transport = null;
          void this.markDeviceKeyRefused().finally(() => {
            this.emit('signingKeyRefused', refusal.reason);
            this.onTransportStateChange('disconnected');
          });
          break;
        }
        if (refusal?.kind === 'final') {
          this.failSignIn(refusal.reason);
          break;
        }
        if (refusal?.kind === 'tryAgain') {
          // Not yet: the 904 behind this is not believed (_saslFailed), the
          // listeners hear why before the drop, and the transport opens the
          // next socket on its growing wait.
          this._saslFailed = true;
          this.emit('authErrorRetry', refusal.reason);
          this.transport?.restart();
          break;
        }
        // IRCv3 FAIL — surface to the app. A silent server rejection is
        // indistinguishable from a client bug at the UI (and has cost
        // real debugging time); the app renders these as system messages.
        this.emit('serverFail', msg.params.join(' '));
        break;
      }

      case 'NOTICE': {
        const target = msg.params[0];
        const text = msg.params[1] || '';
        const buf = target === '*' || target === this._nick ? 'server' : target;

        const noticeActorClass = (msg.tags?.['freeq.at/actor-class'] || msg.tags?.['+freeq.at/actor-class']) as Member['actorClass'] | undefined;
        if (noticeActorClass && from && (target.startsWith('#') || target.startsWith('&'))) {
          this.emit('memberJoined', target, { nick: from, actorClass: noticeActorClass });
          // Roster metadata sent on every agent connect, not chat.
          if (/^registered as \S+$/.test(text)) break;
        }

        // API bearer (sent by the server immediately after SASL success).
        // Capture so the bot can use the same identity it just authenticated
        // to IRC with when calling the /agent/tools/* HTTP surface. The
        // bearer is the bot's IRC session_id, which only the server knows;
        // without this NOTICE there's no production path for a bot to
        // discover its own bearer.
        const bearerMatch = text.match(/^API-BEARER (\S+)$/);
        if (bearerMatch) {
          this._apiBearer = bearerMatch[1];
          // Publishing a pre-key bundle means proving we own the DID we
          // publish under, and this bearer is that proof. It lands either
          // side of e2ee.initialize (started on 900) finishing, so hand it
          // over and let e2ee publish whenever it can.
          e2ee.setAuthToken(this._apiBearer);
          break; // suppress; do not surface to systemMessage
        }

        // AV ticket
        const ticketMatch = text.match(/^AV ticket: (.+)$/);
        if (ticketMatch) {
          const activeId = this._activeAvSession;
          if (activeId) this.emit('avTicket', activeId, ticketMatch[1]);
          break;
        }

        // Pin/unpin sync
        const pinMsgid = msg.tags?.['+freeq.at/pin'];
        const unpinMsgid = msg.tags?.['+freeq.at/unpin'];
        if (pinMsgid && (target.startsWith('#') || target.startsWith('&'))) {
          this.emit('pinAdded', target, pinMsgid, from);
        }
        if (unpinMsgid && (target.startsWith('#') || target.startsWith('&'))) {
          this.emit('pinRemoved', target, unpinMsgid);
        }

        const isAction = text.startsWith('\x01ACTION ') && text.endsWith('\x01');
        if (isAction) {
          this.emit('systemMessage', buf, `${from} ${text.slice(8, -1)}`);
        } else {
          this.emit('systemMessage', buf, `[${from || 'server'}] ${text}`);
        }
        break;
      }

      case 'TAGMSG': {
        const target = msg.params[0];
        const isChannel = target.startsWith('#') || target.startsWith('&');
        const isSelf = this.isSelfSender(from, msg.tags);
        const verdict = this.deliveredVerdict(msg.tags, true);
        if (!isSelf) this.rememberSenderDid(from, msg.tags, verdict);
        // DM thread key = the peer's canonical DID when known (else the nick):
        // our own echo is keyed by the wire target, an incoming DM by the
        // sender, and both collapse to the same DID so a conversation is
        // never split.
        const bufName = isChannel ? target : this.dmKey(isSelf ? target : from);
        // Payloads this line produced, given the verdict when it settles.
        const carriers: { verdict?: Verdict }[] = [];
        // A task event: a ruling's verdict is the line's to find, once its
        // task's opener is known (`waitInLine`), under the same document its
        // judgment checks.
        const act = actTask(msg.tags);
        const isRuling = act !== null && this.checker !== null && RULING_VERBS.has(act.verb);
        const look: Line = {
          tags: msg.tags,
          target,
          ownDid: this.sasl?.did ?? this._authDid ?? undefined,
          targetDid: this.didForNick(target),
        };
        // An opener names its task's referee once its signature checks.
        // With `checkLines` off it is still checked, for that alone: no
        // verdict goes on the line, and no chat line or move is checked.
        let openerChecked: ((settled: Verdict) => void) | undefined;
        if (act?.opens && this.checker !== null) {
          const checked = new Promise<Verdict>((resolve) => {
            openerChecked = resolve;
          });
          const opening = verdict ?? this.startingVerdict(msg.tags, true);
          const openerSigned = firstLook(look)
            .then((first) => (first.kind === 'check' ? first.signed : null))
            .catch(() => null);
          this.nameOnceChecked(act.taskId, act.home, actVenue(look), opening, checked, openerSigned);
          if (verdict === undefined) {
            this.checkLater(opening, { tags: msg.tags, target, from: isSelf ? undefined : from }, openerChecked, undefined, undefined, false);
          }
        }
        if (!isRuling) {
          this.checkLater(verdict, { tags: msg.tags, target, from: isSelf ? undefined : from }, (settled) => {
            for (const carrier of carriers) carrier.verdict = settled;
            openerChecked?.(settled);
          });
        }

        const deleteOf = msg.tags['+draft/delete'];
        if (deleteOf) { this.emit('messageDeleted', bufName, deleteOf, from, msg.tags['account']); break; }

        const reaction = msg.tags['+react'];
        if (reaction) {
          const reactTarget = msg.tags['+reply'];
          if (reactTarget) {
            this.emit('reactionAdded', bufName, reactTarget, reaction, from);
          }
        }

        const unreact = msg.tags['+freeq.at/unreact'];
        if (unreact) {
          const unreactTarget = msg.tags['+reply'];
          if (unreactTarget) {
            this.emit('reactionRemoved', bufName, unreactTarget, unreact, from);
          }
        }

        const typing = msg.tags['+typing'];
        if (typing) {
          this.emit('typing', bufName, from, typing === 'active');
        }

        // Governance signal (TAGMSG to a specific nick, usually us).
        const govSignal = msg.tags['+freeq.at/governance'];
        if (govSignal) {
          const validSignals: GovernanceSignal[] = ['pause', 'resume', 'revoke', 'approval_granted', 'approval_denied', 'budget_exceeded'];
          if ((validSignals as readonly string[]).includes(govSignal)) {
            this.emit('governance', {
              signal: govSignal as GovernanceSignal,
              target,
              by: from || undefined,
              reason: msg.tags['+freeq.at/reason'] || undefined,
            });
          }
        }

        // Coordination event (+freeq.at/event=*). The TAGMSG is the event:
        // the server stores it from this line, and this is the one place
        // `coordinationEvent` fires. De-dupe by eventId against echo.
        const eventType = msg.tags['+freeq.at/event'];
        if (eventType) {
          const payload = this.emitCoordinationEvent(target, from, msg.tags, verdict);
          if (payload) carriers.push(payload);
        }

        // Task event (`act-` tags). Same rule as the coordination branch: the
        // TAGMSG is the event, so this is the one place `actEvent` fires.
        // Inside a history batch the event is held and fired at batch end,
        // the way a replayed edit collapses into its batch above. A ruling,
        // and an event on a task with one still waiting ahead of it, waits
        // in line instead (`waitInLine`).
        const actBatchId = msg.tags['batch'];
        const actBatch = actBatchId ? this.batches.get(actBatchId) : undefined;
        const ahead = act ? this.actTails.get(act.taskId) : undefined;
        const heldIn = actBatch && actBatch.type !== 'draft/multiline' ? actBatch : undefined;
        if (act && (isRuling || ahead)) {
          const item = { buffer: bufName, from, tags: msg.tags, verdict };
          carriers.push(item);
          this.waitInLine(
            act.taskId,
            item,
            heldIn !== undefined || (actBatchId !== undefined && !actBatch),
            heldIn,
            ahead,
            isRuling ? { look } : null,
          );
        } else if (
          actBatch &&
          actBatch.type !== 'draft/multiline' &&
          Object.keys(msg.tags).some((n) => signing.isActTag(n))
        ) {
          // The thread key, not the wire target: a DM's act event is
          // addressed to whoever receives it, and only the key every other
          // TAGMSG feature files under puts the event in the same thread as
          // the line that renders it. Resolved here because the flush below
          // no longer has the sender in hand.
          const held = { buffer: bufName, from, tags: msg.tags, verdict };
          (actBatch.actEvents ??= []).push(held);
          carriers.push(held);
        } else {
          // Not in a batch that is open here. A `batch` tag naming one that
          // never opened is a history line whose envelope was missed.
          const payload = this.emitActEvent(
            bufName, from, msg.tags, actBatchId !== undefined && !actBatch, verdict,
          );
          if (payload) carriers.push(payload);
        }

        const avState = msg.tags['+freeq.at/av-state'];
        const avId = msg.tags['+freeq.at/av-id'];
        if (avState && avId) {
          this.handleAvSessionState(avId, avState, target,
            msg.tags['+freeq.at/av-actor'] || '',
            parseInt(msg.tags['+freeq.at/av-participants'] || '0', 10),
            msg.tags['+freeq.at/av-title']);
        }

        // Per-session MoQ access token, sent as a directed TAGMSG after
        // our av-start/av-join. Stored for avTokenFor(); apps append it
        // to the SFU dial URL as `?jwt=…`.
        const avToken = msg.tags['+freeq.at/av-token'];
        if (avToken && avId) {
          this._avTokens.set(avId, avToken);
          this.emit('avToken', avId, avToken);
        }

        // Machine-readable AV failure (join rejected / start lost a race).
        // Without this, a failed av-join was only a human NOTICE — client
        // call state got set up optimistically and never torn down, leaving
        // a ghost publisher in a session the server never admitted us to.
        const avError = msg.tags['+freeq.at/av-error'];
        if (avError) {
          this.emit('avError', avError, avId || '',
            msg.tags['+freeq.at/av-reason'] || '');
        }
        break;
      }

      case 'TOPIC': {
        const channel = msg.params[0];
        this.emit('topicChanged', channel, msg.params[1] || '', from);
        break;
      }
      case '332': {
        const channel = msg.params[1];
        this.emit('topicChanged', channel, msg.params[2] || '');
        break;
      }

      case '353': {
        const channel = msg.params[2];
        const nicks = (msg.params[3] || '').split(' ').filter(Boolean);
        const members: Array<Partial<Member> & { nick: string }> = [];
        for (const n of nicks) {
          const prefixMatch = n.match(/^([@%+]+)/);
          const prefixes = prefixMatch ? prefixMatch[1] : '';
          const bare = n.slice(prefixes.length);
          members.push({
            nick: bare,
            isOp: prefixes.includes('@'),
            isHalfop: prefixes.includes('%'),
            isVoiced: prefixes.includes('+'),
          });
        }
        this.emit('membersList', channel, members);
        // Accumulate for the atomic end-of-NAMES `membersSync` (366). A fresh
        // sequence (no key yet, because 366 deleted it) starts a new array.
        const key = (channel || '').toLowerCase();
        const acc = this._namesAccum.get(key) ?? [];
        acc.push(...members);
        this._namesAccum.set(key, acc);
        break;
      }

      // Actor classes for members already in the channel (vendor numeric).
      //
      // Sent right after 366. NAMES carries only nicks and prefixes, and the
      // extended-join tag only reaches clients that were already watching, so
      // without this a client that joins a room an agent is already in renders
      // that agent as a person. Format:
      //   :server 674 <me> <channel> :<nick>=<class> <nick>=<class> …
      case '674': {
        const classChannel = msg.params[1];
        const entries = (msg.params[2] || '').split(' ').filter(Boolean);
        for (const entry of entries) {
          const eq = entry.lastIndexOf('=');
          if (eq <= 0) continue;
          const nick = entry.slice(0, eq);
          const actorClass = entry.slice(eq + 1) as Member['actorClass'];
          if (actorClass !== 'agent' && actorClass !== 'external_agent' && actorClass !== 'human') {
            continue;
          }
          this.emit('memberJoined', classChannel, { nick, actorClass });
        }
        break;
      }

      // Structured presence relay. Unlike the AWAY back-compat line, this
      // carries the status for EVERY state — including active/online/idle,
      // where "back from away" is parameterless and the status used to be
      // dropped on the floor.
      case 'PRESENCE': {
        const raw = msg.params[msg.params.length - 1] || '';
        let state: string | undefined;
        let status: string | undefined;
        let task: string | undefined;
        for (const part of raw.split(';')) {
          const eq = part.indexOf('=');
          if (eq <= 0) continue;
          const k = part.slice(0, eq).trim();
          const v = part.slice(eq + 1);
          if (k === 'state') state = v;
          else if (k === 'status') status = v || undefined;
          else if (k === 'task') task = v || undefined;
        }
        if (from && state) {
          this.emit('presence', {
            nick: from,
            did: this.getDidForNick(from),
            state,
            status,
            task,
          });
        }
        break;
      }

      case '366': {
        const namesChannel = msg.params[1];
        // Emit the FULL accumulated roster so consumers can replace the member
        // set atomically — immune to a self-JOIN clear / collision / reconnect
        // leaving it half-populated. Then end the sequence so the next NAMES
        // reply starts fresh.
        const key = (namesChannel || '').toLowerCase();
        this.emit('membersSync', namesChannel, this._namesAccum.get(key) ?? []);
        this._namesAccum.delete(key);
        this.requestHistory({ target: namesChannel, mode: 'latest' });
        break;
      }

      case 'MODE': {
        const target = msg.params[0];
        if (target.startsWith('#') || target.startsWith('&')) {
          const modeStr = msg.params[1] || '';
          const argsWithParam = new Set(['o', 'h', 'v', 'k', 'b']);
          const targetLower = target.toLowerCase();
          let adding = true;
          let argIdx = 2;
          for (const ch of modeStr) {
            if (ch === '+') { adding = true; continue; }
            if (ch === '-') { adding = false; continue; }
            const modeArg = argsWithParam.has(ch) ? msg.params[argIdx++] : undefined;
            // Track +E so we can block plaintext sends; drop the cached
            // e2ee key on -E so we don't keep encrypting with a key the
            // rest of the channel no longer expects.
            if (ch === 'E') {
              if (adding) {
                this._encryptedChannels.add(targetLower);
              } else {
                this._encryptedChannels.delete(targetLower);
                e2ee.removeChannelKey(target);
              }
            }
            this.emit('modeChanged', target, `${adding ? '+' : '-'}${ch}`, modeArg, from);
          }
          const allArgs = msg.params.slice(2).join(' ');
          this.emit('systemMessage', target, `${from} set mode ${modeStr}${allArgs ? ' ' + allArgs : ''}`);
        }
        break;
      }

      case 'AWAY': {
        const awayText = msg.params[0] || null;
        this.emit('userAway', from, awayText);
        // Server broadcasts structured PRESENCE updates via the AWAY
        // mechanism (see freeq-server connection/mod.rs PRESENCE handler).
        // Format: either "<state>" alone, or "<state>: <status text>".
        // Parse back into the structured `presence` event.
        if (awayText) {
          const colonIdx = awayText.indexOf(':');
          let state: string = awayText;
          let status: string | undefined;
          if (colonIdx > 0) {
            state = awayText.slice(0, colonIdx).trim();
            status = awayText.slice(colonIdx + 1).trim() || undefined;
          }
          this.emit('presence', {
            nick: from,
            did: this.getDidForNick(from),
            state,
            status,
            task: undefined,
          });
        } else {
          // AWAY cleared = back to online.
          this.emit('presence', {
            nick: from,
            did: this.getDidForNick(from),
            state: 'online',
          });
        }
        break;
      }

      case 'MARKREAD': {
        // draft/read-marker: reply to our own get/set, or a push from
        // another of our devices. `MARKREAD <target> timestamp=<iso>` or
        // `MARKREAD <target> *`.
        const target = msg.params[0];
        if (target) {
          const raw = msg.params[1];
          const timestamp =
            raw && raw !== '*' && raw.startsWith('timestamp=')
              ? raw.slice('timestamp='.length)
              : null;
          this.emit('readMarker', target, timestamp);
        }
        break;
      }

      case '306':
        this.emit('userAway', this._nick, this.pendingAwayReason || 'away');
        this.pendingAwayReason = null;
        this.emit('systemMessage', 'server', `You are now away: ${this.pendingAwayReason || 'away'}`);
        break;

      case '305':
        this.pendingAwayReason = null;
        this._currentAway = null;
        this.emit('userAway', this._nick, null);
        this.emit('systemMessage', 'server', 'You are no longer away');
        break;

      case 'BATCH': {
        const ref = msg.params[0];
        if (ref.startsWith('+')) {
          const id = ref.slice(1);
          const type = msg.params[1] || '';
          const target = msg.params[2] || '';
          if (type === 'draft/multiline') {
            // Per spec, the BATCH opener carries the assembled message's
            // metadata (msgid, time, account, client-only tags). Capture
            // those plus the sender from the prefix; the per-chunk
            // PRIVMSGs only carry `batch=<id>`.
            const openerTags: Record<string, string> = {};
            for (const [k, v] of Object.entries(msg.tags)) {
              if (k !== 'batch') openerTags[k] = v;
            }
            const parentBatchId = msg.tags['batch']; // nesting (e.g. inside chathistory)
            // One row of the parent's page, however many lines it carries.
            this.countHistoryRow(parentBatchId);
            this.batches.set(id, {
              type,
              target,
              messages: [],
              openerTags,
              openerFrom: from,
              multilineLines: [],
              parentBatchId,
            });
          } else {
            this.batches.set(id, { type, target, messages: [] });
          }
        } else if (ref.startsWith('-')) {
          const id = ref.slice(1);
          const batch = this.batches.get(id);
          if (batch) {
            this.batches.delete(id);
            if (batch.type === 'draft/multiline') {
              // Assemble per concat rules, decrypt if encrypted, and
              // emit a single `message` event (or push into a parent
              // batch if this was nested).
              await this.dispatchAssembledMultiline(batch);
            } else if (batch.type === 'draft/chathistory-targets') {
              // The TARGETS list envelope: its lines are CHATHISTORY
              // TARGETS commands, each already handled individually, and it
              // has no target of its own — emitting it as a historyBatch
              // handed the app a meaningless ('', []) every login.
            } else {
              let key = batch.target;
              if (key && !key.startsWith('#') && !key.startsWith('&')) {
                key = this.dmKey(key);
                if (!isDid(key)) {
                  // No binding was ever learned for this conversation (its
                  // TARGETS entry may have been lost to the login burst).
                  // The replayed rows themselves name the partner: recover
                  // the DID from a non-self account tag and learn the
                  // display binding, so the batch cannot mint a nick-keyed
                  // twin of a DID-keyed thread.
                  const own = this._authDid;
                  const partner = batch.messages
                    .map((m) => m.tags?.['account'])
                    .find((a) => a && isDid(a) && a !== own);
                  if (partner) {
                    this._didToNick.set(partner, batch.target.toLowerCase());
                    key = partner;
                  }
                }
              }
              this.emit(
                'historyBatch', key, batch.messages,
                this.takeHistoryRequest(batch.target),
                batch.rows ?? 0,
              );
            }
            // Held task events ride out with the batch, in wire order,
            // after the lines they refer to.
            for (const held of batch.actEvents ?? []) {
              this.emitActEvent(held.buffer, held.from, held.tags, true, held.verdict);
            }
            // A ruling read inside it, and what waits behind one, go on now.
            batch.actsSettled?.settle('closed');
            this.startDeferredChecks(batch);
          }
        }
        break;
      }

      case 'CHATHISTORY': {
        const sub = msg.params[0];
        if (sub === 'TARGETS' && msg.params[1]) {
          const displayNick = msg.params[1];
          const timestamp = msg.params[2] || undefined;
          // The server names the conversation partner's identity in the
          // `freeq.at/partner-did` tag; the param is only a display nick
          // (possibly historical — offline peers, renames). Key the
          // conversation by the DID when present: emit it as the target and
          // fetch history by it, so the reply batch (whose target echoes the
          // request) is DID-keyed too — live messages and replay then agree
          // on what a conversation is. Absent tag (older server) → nick
          // behavior, unchanged.
          const partnerDid = msg.tags['freeq.at/partner-did'];
          const key = partnerDid && isDid(partnerDid) ? partnerDid : displayNick;
          if (key !== displayNick) {
            // Learn the display direction only (DID→nick): the nick may be
            // historical, so binding it for addressing (nick→DID) could
            // route a fresh nick owner's messages to the old identity.
            this._didToNick.set(key, displayNick.toLowerCase());
          }
          // Canonical event name (renamed from `dmTarget` — CHATHISTORY
          // TARGETS returns channels too, not just DMs).
          this.emit('historyTarget', key, timestamp);
          // Deprecated alias — kept for one release for backwards compat.
          this.emit('dmTarget', key);
          this.requestHistory({ target: key, mode: 'latest' });
        }
        break;
      }

      case 'INVITE':
        if (msg.params.length >= 2) {
          this.emit('invited', msg.params[1], from);
          this.emit('systemMessage', 'server', `${from} invited you to ${msg.params[1]}`);
        }
        break;

      // Error numerics
      case '401': {
        const failTarget = msg.params[1];
        // A name nobody holds ends any WHOIS out for it, so listeners waiting
        // on an answer are released rather than left pending forever.
        this.emit('whoisEnd', failTarget || '');
        // Show a name rather than a raw did:… string, and file the notice
        // under the CANONICAL conversation key (dmKey) — keying by the raw
        // fail target created a nick-keyed ghost thread holding nothing but
        // offline notices whenever the wire target was a nick.
        const shown = failTarget && isDid(failTarget)
          ? (this.getNickForDid(failTarget) ?? failTarget)
          : failTarget;
        this.emit('systemMessage', failTarget ? this.dmKey(failTarget) : 'server',
          `${shown} is offline — message saved, they'll see it next time they connect`);
        break;
      }
      case '404':
        this.emit('systemMessage', msg.params[1] || 'server', msg.params[2] || 'Cannot send to channel');
        break;
      case '473':
        this.emit('systemMessage', msg.params[1] || 'server', `Cannot join ${msg.params[1]} — invite only (+i)`);
        this.emit('joinRejected', msg.params[1] || '', '473', 'invite only (+i)');
        break;
      case '474':
        this.emit('systemMessage', msg.params[1] || 'server', `Cannot join ${msg.params[1]} — you are banned`);
        this.emit('joinRejected', msg.params[1] || '', '474', 'you are banned');
        break;
      case '475':
        this.emit('systemMessage', msg.params[1] || 'server', `Cannot join ${msg.params[1]} — incorrect channel key`);
        this.emit('joinRejected', msg.params[1] || '', '475', 'incorrect channel key');
        break;
      case '477': {
        const ch = msg.params[1] || '';
        this.emit('systemMessage', 'server', `Cannot join ${ch}: ${msg.params[2] || 'Policy acceptance required'}`);
        this.emit('joinGateRequired', ch);
        this.emit('joinRejected', ch, '477', 'policy acceptance required');
        break;
      }
      case '482':
        this.emit('systemMessage', msg.params[1] || 'server', msg.params[2] || 'Not operator');
        break;

      // WHOIS
      case '311': {
        const whoisNick = msg.params[1] || '';
        const info = {
          user: msg.params[2],
          host: msg.params[3],
          realname: msg.params[5] || msg.params[4],
          did: undefined,
          handle: undefined,
        };
        this.emit('whois', whoisNick, info);
        // Accumulate for requestWhois() Promise.
        const lc = whoisNick.toLowerCase();
        const buf = this._whoisBuffer.get(lc) ?? { nick: whoisNick, fetchedAt: 0 };
        buf.user = info.user;
        buf.host = info.host;
        buf.realname = info.realname;
        this._whoisBuffer.set(lc, buf);
        if (!this.backgroundWhois.has(lc)) {
          this.emit('systemMessage', 'server', `WHOIS ${whoisNick}: ${msg.params[2]}@${msg.params[3]} (${msg.params[5] || msg.params[4]})`);
        }
        break;
      }
      case '312': {
        const whoisNick = msg.params[1] || '';
        this.emit('whois', whoisNick, { server: msg.params[2] });
        const lc = whoisNick.toLowerCase();
        const buf = this._whoisBuffer.get(lc) ?? { nick: whoisNick, fetchedAt: 0 };
        buf.server = msg.params[2];
        this._whoisBuffer.set(lc, buf);
        if (!this.backgroundWhois.has(lc)) {
          this.emit('systemMessage', 'server', `  Server: ${msg.params[2]}`);
        }
        break;
      }
      case '318': {
        // End of WHOIS. Resolve any pending requestWhois() Promise(s)
        // for this nick with the accumulated info.
        const lc = (msg.params[1] || '').toLowerCase();
        this.emit('whoisEnd', msg.params[1] || '');
        this.backgroundWhois.delete(lc);
        const buf = this._whoisBuffer.get(lc);
        this._whoisBuffer.delete(lc);
        const waiters = this._pendingWhois.get(lc);
        if (waiters) {
          this._pendingWhois.delete(lc);
          const info: WhoisInfo = {
            nick: buf?.nick ?? msg.params[1] ?? '',
            user: buf?.user,
            host: buf?.host,
            realname: buf?.realname,
            server: buf?.server,
            did: buf?.did,
            handle: buf?.handle,
            channels: buf?.channels,
            fetchedAt: Date.now(),
          };
          for (const w of waiters) {
            clearTimeout(w.timer);
            w.resolve(info);
          }
        }
        break;
      }
      case '319': {
        const whoisNick = msg.params[1] || '';
        this.emit('whois', whoisNick, { channels: msg.params[2] });
        const lc = whoisNick.toLowerCase();
        const buf = this._whoisBuffer.get(lc) ?? { nick: whoisNick, fetchedAt: 0 };
        buf.channels = msg.params[2];
        this._whoisBuffer.set(lc, buf);
        if (!this.backgroundWhois.has(lc)) {
          this.emit('systemMessage', 'server', `  Channels: ${msg.params[2]}`);
        }
        break;
      }
      case '330': {
        const whoisNick = msg.params[1] || '';
        const did = msg.params[2]?.trim() || undefined;
        this.emit('whois', whoisNick, { did });
        if (whoisNick && did) {
          this.emit('memberDid', whoisNick, did);
          // Populate internal bidirectional cache (used by getDidForNick /
          // getNickForDid / requestWhois). Lowercase nick key for
          // case-insensitive lookup. Forget any previous nick that was
          // bound to this DID (e.g. after NICK change).
          const lc = whoisNick.toLowerCase();
          const prevDid = this._nickToDid.get(lc);
          if (prevDid && prevDid !== did) this._didToNick.delete(prevDid);
          this.learn(whoisNick, did, false);
          // Accumulate for the requestWhois() Promise.
          const buf = this._whoisBuffer.get(lc) ?? { nick: whoisNick, fetchedAt: 0 };
          buf.did = did;
          this._whoisBuffer.set(lc, buf);
          prefetchProfiles([did]);
        }
        if (!this.backgroundWhois.has(whoisNick.toLowerCase())) {
          this.emit('systemMessage', 'server', `  DID: ${did}`);
        }
        break;
      }
      case '673': {
        const whoisNick = msg.params[1] || '';
        const classStr = msg.params[2] || '';
        const match = classStr.match(/actor_class=(\w+)/);
        if (match && whoisNick) {
          this.emit('memberJoined', '', { nick: whoisNick, actorClass: match[1] as Member['actorClass'] });
        }
        if (!this.backgroundWhois.has(whoisNick.toLowerCase())) {
          this.emit('systemMessage', 'server', `  Actor class: ${classStr}`);
        }
        break;
      }
      case '671': {
        const whoisNick = msg.params[1] || '';
        const info = msg.params[2]?.trim() ?? '';
        const lc = whoisNick.toLowerCase();
        const handle = info.match(/^AT Protocol handle:\s*(\S+)$/)?.[1];
        if (handle) {
          this.emit('whois', whoisNick, { handle });
          const buf = this._whoisBuffer.get(lc) ?? { nick: whoisNick, fetchedAt: 0 };
          buf.handle = handle;
          this._whoisBuffer.set(lc, buf);
        }
        if (!this.backgroundWhois.has(lc)) {
          this.emit('systemMessage', 'server', `  ${info}`);
        }
        break;
      }

      // Channel list
      case '321':
        break;
      case '322': {
        const chName = msg.params[1] || '';
        const chCount = parseInt(msg.params[2] || '0', 10);
        const chTopic = msg.params[3] || '';
        this.emit('channelListEntry', { name: chName, topic: chTopic, count: chCount });
        this.emit('systemMessage', 'server', `  ${chName} (${chCount}) ${chTopic}`);
        break;
      }
      case '323':
        this.emit('channelListEnd');
        break;

      // MOTD
      case '375':
        this.emit('motdStart');
        this.emit('systemMessage', 'server', msg.params[msg.params.length - 1]);
        break;
      case '372': {
        const motdLine = msg.params[msg.params.length - 1];
        this.emit('systemMessage', 'server', motdLine);
        this.emit('motd', motdLine.replace(/^- ?/, ''));
        break;
      }

      default:
        if (/^\d{3}$/.test(msg.command)) {
          this.emit('systemMessage', 'server', msg.params.slice(1).join(' '));
        }
        break;
    }
  }

  private handleCap(msg: IRCMessage): void {
    const sub = (msg.params[1] || '').toUpperCase();
    if (sub === 'LS') {
      const available = msg.params.slice(2).join(' ');
      const wantedCaps: string[] = [];
      const caps = [
        'message-tags', 'server-time', 'batch', 'multi-prefix',
        'echo-message', 'account-notify', 'account-tag', 'extended-join', 'away-notify',
        'draft/chathistory', 'draft/multiline', 'draft/read-marker',
        // Requested rather than merely read off the LS line: the ACK is the
        // server's own confirmation that it verifies chat documents, and
        // signing is gated on it (see `SIGNING_CAP`).
        SIGNING_CAP,
        // Task events reach only the connections that ask for them. This
        // SDK's callers are agents, which are the audience — a bot that can
        // send a task step and never see another one has half a conversation.
        'freeq.at/act',
      ];
      for (const c of caps) {
        // `draft/multiline` advertises with params (`=max-bytes=…,max-lines=…`)
        // — capture them for the chunker. The base `includes()` match still
        // works because the cap name is a prefix of the full token.
        if (c === 'draft/multiline') {
          const m = available.match(/draft\/multiline(?:=([^\s]+))?/);
          if (m) {
            wantedCaps.push(c);
            if (m[1]) this.parseMultilineCapParams(m[1]);
          }
        } else if (available.includes(c)) {
          wantedCaps.push(c);
        }
      }
      // Negotiate `sasl` whenever the bot has SOME way to authenticate:
      // either a pre-issued token (pds-session/pds-oauth) OR a signer
      // callback (crypto / did:key). Previously only the token branch
      // qualified, so JS bots using did:key never reached SASL.
      const wantsSasl = this.hasSaslCredentials && available.includes('sasl');
      if (wantsSasl) {
        wantedCaps.push('sasl');
      }
      if (wantedCaps.length) {
        this.raw(`CAP REQ :${wantedCaps.join(' ')}`);
      } else {
        this.raw('CAP END');
      }
    } else if (sub === 'ACK') {
      const caps = msg.params.slice(2).join(' ');
      for (const c of caps.split(' ')) this.ackedCaps.add(c);
      const canSasl = this.ackedCaps.has('sasl') && this.hasSaslCredentials;
      if (canSasl) {
        this.raw('AUTHENTICATE ATPROTO-CHALLENGE');
      } else {
        this.raw('CAP END');
      }
    } else if (sub === 'NAK') {
      this.raw('CAP END');
    }
  }

  private async handleAuthenticate(msg: IRCMessage): Promise<void> {
    const param = msg.params[0] || '';
    if (param === '+' || !param) return;

    // Decode the raw challenge bytes the server sent. Two parallel
    // uses:
    //   - PDS methods need only the nonce (echoed back so the server
    //     can bind the PDS verification to this specific challenge).
    //   - Crypto / did:key signs the raw challenge bytes themselves
    //     and puts the signature in the response.
    const padded = param.replace(/-/g, '+').replace(/_/g, '/');
    let rawChallengeBytes = new Uint8Array(0);
    let challengeNonce: string | undefined;
    try {
      const bin = atob(padded + '='.repeat((4 - (padded.length % 4)) % 4));
      rawChallengeBytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) rawChallengeBytes[i] = bin.charCodeAt(i);
      const challenge = JSON.parse(new TextDecoder().decode(rawChallengeBytes));
      challengeNonce = challenge.nonce;
    } catch { /* proceed without nonce — pds-* path will still work for legacy servers */ }

    const method = this.sasl?.method || 'pds-session';

    // ── Crypto / did:key auth — sign the raw challenge bytes ──
    let signature = this.sasl?.token ?? '';
    if (method === 'crypto') {
      if (!this.sasl?.signer) {
        log.warn('[freeq-sdk] SASL method=crypto requires a signer callback in setSaslCredentials; aborting');
        this.raw('AUTHENTICATE *');
        return;
      }
      try {
        signature = await this.sasl.signer(rawChallengeBytes);
      } catch (e) {
        log.error('[freeq-sdk] Crypto SASL signer threw:', e);
        this.raw('AUTHENTICATE *');
        return;
      }
    }

    const response = JSON.stringify({
      did: this.sasl?.did,
      method,
      signature,
      pds_url: this.sasl?.pdsUrl,
      challenge_nonce: challengeNonce,
      owner_did: this.sasl?.ownerDid,
    });
    const encoded = btoa(response)
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');

    if (encoded.length > MAX_SASL_RESPONSE_CHARS) {
      log.error(
        `[freeq-sdk] SASL response is ${encoded.length} chars, over the ${MAX_SASL_RESPONSE_CHARS} the server accepts; aborting`,
      );
      this.raw('AUTHENTICATE *');
      return;
    }

    // One line however long: every freeq server takes it, and only newer
    // ones join chunks.
    this.raw(`AUTHENTICATE ${encoded}`);
  }

  private handleAvSessionState(
    sessionId: string,
    action: string,
    channel: string,
    actorNick: string,
    _participantCount: number,
    title?: string,
  ): void {
    const existing = this._avSessions.get(sessionId);

    switch (action) {
      case 'started': {
        const session: AvSession = {
          id: sessionId,
          channel,
          createdBy: '',
          createdByNick: actorNick,
          title: title || undefined,
          participants: new Map([[actorNick, {
            did: '',
            nick: actorNick,
            role: 'host' as const,
            joinedAt: new Date(),
          }]]),
          state: 'active',
          startedAt: new Date(),
        };
        this._avSessions.set(sessionId, session);
        this.emit('avSessionUpdate', session);
        if (actorNick.toLowerCase() === this._nick.toLowerCase()) {
          this._activeAvSession = sessionId;
        }
        break;
      }
      case 'joined': {
        if (existing && existing.state === 'active') {
          const updated = { ...existing, participants: new Map(existing.participants) };
          updated.participants.set(actorNick, {
            did: '',
            nick: actorNick,
            role: 'speaker' as const,
            joinedAt: new Date(),
          });
          this._avSessions.set(sessionId, updated);
          this.emit('avSessionUpdate', updated);
          if (actorNick.toLowerCase() === this._nick.toLowerCase()) {
            this._activeAvSession = sessionId;
          }
        }
        break;
      }
      case 'left': {
        if (existing && existing.state === 'active') {
          const updated = { ...existing, participants: new Map(existing.participants) };
          updated.participants.delete(actorNick);
          this._avSessions.set(sessionId, updated);
          this.emit('avSessionUpdate', updated);
        }
        break;
      }
      case 'ended': {
        if (existing) {
          const ended = { ...existing, state: 'ended' as const, participants: new Map<string, AvParticipant>() };
          this._avSessions.set(sessionId, ended);
          this.emit('avSessionUpdate', ended);
          setTimeout(() => {
            this._avSessions.delete(sessionId);
            this.emit('avSessionRemoved', sessionId);
          }, 5000);
        }
        if (this._activeAvSession === sessionId) {
          this._activeAvSession = null;
        }
        break;
      }
    }
  }

  // ── Channels ──

  /** Send IRC QUIT. Closes the session cleanly on the server side. */
  quit(reason?: string): void {
    this.raw(reason ? `QUIT :${reason}` : 'QUIT');
  }

  /** JOIN multiple channels at once (comma-separated wire form). */
  joinMany(channels: string[]): void {
    if (channels.length === 0) return;
    this.raw(`JOIN ${channels.join(',')}`);
  }

  // ── Messaging extensions ──

  /** PRIVMSG with arbitrary IRCv3 tags. Caller-managed escaping is handled
   *  by the SDK's format() helper. Signs like any other message — the
   *  covered coordination tags ride inside the document. */
  sendTagged(target: string, text: string, tags: Record<string, string>): void {
    void this.signedPrivmsg(this.wireTargetFor(target), text, tags);
  }

  /** Send a NOTICE. Signed like a PRIVMSG — the server verifies both against
   *  the same document. A DM peer resolves to their DID where it's known,
   *  which is what gives the signature a venue a verifier can rebuild.
   *
   *  **A notice leaves no record, so its signature cannot be checked later.**
   *  The server stores and logs messages only (persistence is gated on
   *  PRIVMSG), so a notice is verifiable in flight and by nothing afterwards:
   *  it is absent from channel history, from CHATHISTORY replay, and from
   *  `/api/v1/verify`. That is deliberate for the server's own notices —
   *  command results, errors, the API bearer — which are control chatter
   *  nobody wants in history.
   *
   *  Choose on that basis. Something the sender should be able to *prove*
   *  later — an answer, a result, a decision — wants `sendMessage`. Chatter
   *  that should not be on the record — "restarting", "backing off", a reply
   *  to another bot that must not start a loop — is what a notice is for, and
   *  there the missing record costs nothing. The convention that nothing
   *  auto-replies to a notice is a real reason to use one when talking to
   *  other automation; it is not a reason to use one for output a person
   *  reads and may rely on. */
  sendNotice(target: string, text: string, tags: Record<string, string> = {}): void {
    void this.enqueueSend(() =>
      this.writeSignedMessage('NOTICE', this.wireTargetFor(target), text, tags),
    );
  }

  /** TAGMSG (tags-only, no body) to a target.
   *
   *  A TAGMSG carrying a mutation — a delete, a reaction, its removal — is
   *  signed like one sent through the named helpers. The generic door and the
   *  named ones lead to the same place: which method a caller reached for is
   *  not a reason for one event to be provable and another not. Ephemera
   *  (typing, AV signalling) go out as they always have. */
  sendTagmsg(target: string, tags: Record<string, string>): void {
    const mutation = mutationIn(tags);
    if (!mutation) {
      this.raw(format('TAGMSG', [target], tags));
      return;
    }
    const { kind, subject, emoji } = mutation;
    this.signedMutation(kind, this.wireTargetFor(target), tags, subject, emoji);
  }

  /** Send a media attachment (image/audio/video URL with metadata).
   *  Server side stores the media tags; rich clients render the embed.
   *  Signs like any other message, and the media tags are inside the
   *  document: a reader renders them, so a signature that skipped them would
   *  leave a relay free to change what the reader sees. */
  sendMedia(
    target: string,
    media: { url: string; mime?: string; alt?: string; width?: number; height?: number; durationMs?: number; sizeBytes?: number; fallback?: string },
  ): void {
    const tags: Record<string, string> = { '+freeq.at/media-url': media.url };
    if (media.mime) tags['+freeq.at/media-mime'] = media.mime;
    if (media.alt) tags['+freeq.at/media-alt'] = media.alt;
    if (media.width !== undefined) tags['+freeq.at/media-w'] = String(media.width);
    if (media.height !== undefined) tags['+freeq.at/media-h'] = String(media.height);
    if (media.durationMs !== undefined) tags['+freeq.at/media-duration'] = String(media.durationMs);
    if (media.sizeBytes !== undefined) tags['+freeq.at/media-size'] = String(media.sizeBytes);
    const body = media.fallback ?? `📎 ${media.url}`;
    void this.signedPrivmsg(this.wireTargetFor(target), body, tags);
  }

  /** Attach link-preview metadata to a message. Signed, same as media, with
   *  the preview's fields covered for the same reason. */
  sendLinkPreview(
    target: string,
    preview: { url: string; title?: string; description?: string; imageUrl?: string },
  ): void {
    const tags: Record<string, string> = { '+freeq.at/link-url': preview.url };
    if (preview.title) tags['+freeq.at/link-title'] = preview.title;
    if (preview.description) tags['+freeq.at/link-desc'] = preview.description;
    if (preview.imageUrl) tags['+freeq.at/link-image'] = preview.imageUrl;
    const fallback = preview.title && preview.description
      ? `🔗 ${preview.title} — ${preview.description} (${preview.url})`
      : preview.title
        ? `🔗 ${preview.title} (${preview.url})`
        : `🔗 ${preview.url}`;
    void this.signedPrivmsg(this.wireTargetFor(target), fallback, tags);
  }

  /** Send a message and await the server-assigned msgid via echo-message.
   *  Resolves with the msgid the server stamps on the echo. Requires
   *  `echo-message` cap (negotiated by default). Timeouts after 5s. */
  sendAndAwaitEcho(target: string, text: string, tags: Record<string, string> = {}): Promise<string> {
    return new Promise<string>((resolve, reject) => {
      const nonce = `echo-${Date.now().toString(16)}${Math.floor(Math.random() * 0xffffffff).toString(16).padStart(8, '0')}`;
      const fullTags = { ...tags, '+freeq.at/echo-nonce': nonce };
      const timer = setTimeout(() => {
        this.off('raw', onRaw);
        reject(new Error('sendAndAwaitEcho timed out waiting for echo-message'));
      }, 5000);
      const onRaw = (_line: string, parsed: IRCMessage): void => {
        if (parsed.command !== 'PRIVMSG' && parsed.command !== 'TAGMSG') return;
        if (parsed.tags?.['+freeq.at/echo-nonce'] !== nonce) return;
        const msgid = parsed.tags?.['msgid'];
        if (!msgid) return;
        clearTimeout(timer);
        this.off('raw', onRaw);
        resolve(msgid);
      };
      this.on('raw', onRaw);
      // Through the signing path, not a hand-built line: a helper that
      // bypasses signedPrivmsg sends unsigned even when signing is armed.
      // The nonce tag is not a covered field, so it rides outside the
      // signed document.
      void this.signedPrivmsg(this.wireTargetFor(target), text, fullTags);
    });
  }

  /** Send a threaded reply (alias for sendReply, named to match Rust SDK
   *  `reply_in_thread`). */
  sendReplyInThread(target: string, parentMsgId: string, text: string): void {
    this.sendReply(target, parentMsgId, text);
  }

  // ── Typing indicators ──

  /** Start a typing indicator in a target (channel or DM). */
  startTyping(target: string): void {
    this.raw(format('TAGMSG', [target], { '+typing': 'active' }));
  }

  /** Stop a typing indicator. */
  stopTyping(target: string): void {
    this.raw(format('TAGMSG', [target], { '+typing': 'done' }));
  }

  // ── Identity resolution (sync getters; cache is auto-populated) ──

  /** Sync lookup: nick → DID. Returns undefined if unknown.
   *  Auto-populated from WHOIS 330, JOIN account tags, and ACCOUNT notify. */
  getDidForNick(nick: string): string | undefined {
    return this._nickToDid.get(nick.toLowerCase()) ?? this.nickToDid?.(nick);
  }

  /** Sync lookup: DID → current nick. Returns undefined if unknown.
   *  Needed for AGENT PAUSE/REVOKE which take nicks, not DIDs. */
  getNickForDid(did: string): string | undefined {
    return this._didToNick.get(did);
  }

  // ── Agent lifecycle ──

  /** Declare actor_class for this session. Class is one of:
   *  'agent' | 'external_agent' | 'human'. Broadcast to shared channels. */
  registerAgent(actorClass: 'agent' | 'external_agent' | 'human'): void {
    this.raw(`AGENT REGISTER :class=${actorClass}`);
  }

  /** Submit a provenance declaration (JSON value, base64url-encoded on
   *  the wire). For agents, typically a FreeqBotDelegation/v1 cert. */
  submitProvenance(provenance: unknown): void {
    const json = JSON.stringify(provenance);
    const bytes = new TextEncoder().encode(json);
    // base64url, no padding.
    let b64 = btoa(String.fromCharCode(...bytes));
    b64 = b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    this.raw(`PROVENANCE :${b64}`);
  }

  /** Update structured agent presence (state, status, task). */
  setPresence(state: string, status?: string, task?: string): void {
    const parts = [`state=${state}`];
    if (status) parts.push(`status=${status}`);
    if (task) parts.push(`task=${task}`);
    this.raw(`PRESENCE :${parts.join(';')}`);
  }

  /** Send a single heartbeat. */
  sendHeartbeat(state: string, ttlSeconds: number): void {
    this.raw(`HEARTBEAT :state=${state};ttl=${ttlSeconds}`);
  }

  /** Start a background heartbeat loop at the given interval (ms).
   *  TTL is set to 2× interval per Rust SDK convention. */
  startHeartbeat(intervalMs: number): HeartbeatHandle {
    if (this._agentHeartbeatTimer) clearInterval(this._agentHeartbeatTimer);
    const ttl = Math.max(1, Math.floor(intervalMs / 1000) * 2);
    // First beat immediately so server marks us alive without waiting.
    this.sendHeartbeat('active', ttl);
    this._agentHeartbeatTimer = setInterval(() => {
      try { this.sendHeartbeat('active', ttl); }
      catch { /* socket gone; next reconnect re-arms */ }
    }, intervalMs);
    return {
      stop: () => {
        if (this._agentHeartbeatTimer) {
          clearInterval(this._agentHeartbeatTimer);
          this._agentHeartbeatTimer = null;
        }
      },
    };
  }

  // ── Governance ──

  /** Request approval from channel ops for a capability use. */
  requestApproval(channel: string, capability: string, resource?: string): void {
    const tail = resource ? `${capability};resource=${resource}` : capability;
    this.raw(`APPROVAL_REQUEST ${channel} :${tail}`);
  }

  /** Op-only. Pause target agent — expects PRESENCE=paused within 10s. */
  pauseAgent(nick: string, reason?: string): void {
    this.raw(reason ? `AGENT PAUSE ${nick} :${reason}` : `AGENT PAUSE ${nick}`);
  }

  /** Op-only. Resume a paused agent. */
  resumeAgent(nick: string): void {
    this.raw(`AGENT RESUME ${nick}`);
  }

  /** Op-only. Revoke capabilities + force disconnect. */
  revokeAgent(nick: string, reason?: string): void {
    this.raw(reason ? `AGENT REVOKE ${nick} :${reason}` : `AGENT REVOKE ${nick}`);
  }

  /** Op approval response. */
  approveAgent(nick: string, capability: string): void {
    this.raw(`AGENT APPROVE ${nick} ${capability}`);
  }

  /** Op denial response. */
  denyAgent(nick: string, capability: string, reason?: string): void {
    this.raw(reason
      ? `AGENT DENY ${nick} ${capability} :${reason}`
      : `AGENT DENY ${nick} ${capability}`);
  }

  // ── Coordination events ──

  /** Emit a coordination event as paired TAGMSG (for storage) +
   *  companion PRIVMSG (for rich-client rendering). Returns the
   *  server-stored event ID.
   *
   *  Against a server that verifies documents the TAGMSG is signed over its
   *  own document and carries a signer-minted ULID; against one that doesn't,
   *  the pair is exactly what a pre-signing client sent, legacy id and all.
   *  Either way the returned id is the id the server files, because callers
   *  reference it. */
  emitEvent(
    channel: string,
    eventType: string,
    payload: unknown,
    opts: EmitEventOptions = {},
  ): string {
    const payloadJson = JSON.stringify(payload);
    // Percent-encode `;` and ` ` so the value survives both IRCv3 tag
    // escape and the server's url-decode pass (see proposal §5.0).
    const encoded = payloadJson.replace(/;/g, '%3B').replace(/ /g, '%20');
    // Decided before the signature exists, because the id is returned now:
    // a signed event is filed under the ULID its signature covers, an
    // unsigned one under the legacy id the server reads from `msgid`.
    //
    // A caller-supplied id that is not ULID-shaped takes the unsigned path
    // whole: a server will not adopt it, so signing over it would file the
    // event under an id its own document does not name — and the caller,
    // holding the id it chose, would be pointing at nothing.
    const signable =
      this.ackedCaps.has(SIGNING_CAP) &&
      // A key still being generated counts: the send waits for the
      // registration, so by the time this event reaches the wire it can be
      // signed — and deciding otherwise would emit unsigned events for the
      // first moments of every session.
      this.signing.canSign(channel, { keyPending: this.msgSigReady !== null }) &&
      (opts.eventId === undefined || isUlid(opts.eventId));
    const eventId = opts.eventId ?? (signable ? signing.newEventId() : mintEventId());
    const tags: Record<string, string> = {
      '+freeq.at/event': eventType,
      '+freeq.at/payload': encoded,
    };
    if (opts.refId) tags['+freeq.at/ref'] = opts.refId;
    if (opts.extraTags) Object.assign(tags, opts.extraTags);
    const humanText = opts.humanText ?? `${eventType}`;
    if (!signable) {
      // Byte-for-byte what a pre-signing client sends, `msgid` first — but
      // still through the queue, so an unsigned event cannot overtake a
      // signed send that is still waiting on its signature.
      const legacy = { msgid: eventId, ...tags };
      void this.enqueueSend(async () => {
        this.raw(format('TAGMSG', [channel], legacy));
        this.raw(format('PRIVMSG', [channel, humanText], legacy));
      });
      return eventId;
    }
    void this.enqueueSend(() =>
      this.signedCoordinationEvent(channel, eventType, eventId, encoded, tags, humanText, opts.refId),
    );
    return eventId;
  }

  /**
   * Put a signed coordination event on the wire: the TAGMSG that is the
   * stored artifact, then the companion message that renders it.
   *
   * Two documents, each signing its own id. The message is an ordinary
   * message whose covered coordination tags name the event — which is what
   * joins the pair without either one signing the other's bytes.
   */
  private async signedCoordinationEvent(
    channel: string,
    eventType: string,
    eventId: string,
    encodedPayload: string,
    tags: Record<string, string>,
    humanText: string,
    refId?: string,
  ): Promise<void> {
    const signed = await this.signing.signCoordination(channel, eventType, {
      eventId,
      payload: encodedPayload,
      ref: refId,
      // Rendered, so covered: a reader shows it as the evidence's icon and
      // label, and a bot reads it off the event.
      evidence: tags['+freeq.at/evidence-type'],
    });
    const wireTags = { ...tags };
    if (signed) {
      wireTags[signing.EVENT_ID_TAG] = signed.eventId;
      wireTags[signing.SIG_TAG] = signed.sigTag;
    } else {
      // Signing was expected and did not happen. The caller already holds
      // this id, so it still has to be the id the server files: the legacy
      // tag is the only one an unsigned event is filed under.
      wireTags['msgid'] = eventId;
    }
    this.raw(format('TAGMSG', [channel], wireTags));
    // The companion is an ordinary message signing its own id. The TAGMSG
    // is the event — it carries the event id under its own signature — and
    // the companion is a rendering of it: it carries the event tags a
    // reader draws a card from, and no claim to the event's id.
    await this.writeSignedMessage('PRIVMSG', channel, humanText, { ...tags });
  }

  /** Resolves at this connection's welcome (001); rejects if the connection
   *  ends first. */
  private welcomeOfThisConnection(): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const done = (): void => {
        this.off('registered', onWelcome);
        this.off('connectionStateChanged', onState);
      };
      const onWelcome = (): void => {
        done();
        resolve();
      };
      const onState = (state: TransportState): void => {
        if (state !== 'disconnected') return;
        done();
        reject(new Error('the connection ended before the task event was sent'));
      };
      this.on('registered', onWelcome);
      this.on('connectionStateChanged', onState);
    });
  }

  /**
   * Put a task event on the wire: the signed TAGMSG that *is* the event, then
   * the plain-text companion that renders it for people.
   *
   * The same paired send the coordination emitter does, and for the same
   * reason — two documents, each signing its own id. The companion links back
   * with `+freeq.at/ref`, which is on chat's covered list; an `act-` name there
   * would sit outside every signature, because those belong to task messages
   * alone.
   *
   * Returns the event's id — which, for an opener, is the task's id.
   */
  async sendAct(
    target: string,
    actTags: Record<string, string>,
    opts: { humanText?: string; taskId?: string } = {},
  ): Promise<string> {
    const eventId = signing.newEventId();
    // A task event sent before the welcome belongs to the connection it was
    // made on: it waits for that connection's welcome, and fails if the
    // connection ends first, as the Rust SDK queues it per connection.
    if (!this._welcomed) {
      // With no connection at all there is none for it to belong to.
      if (this._connectionState === 'disconnected') {
        throw new Error('the connection ended before the task event was sent');
      }
      await this.welcomeOfThisConnection();
    }
    // The connection it belongs to, checked again at its turn and before its
    // line is written: it fails as the Rust SDK's does if that connection has
    // ended. `_welcomed` alone would pass on a later connection's welcome;
    // each connection steps the epoch.
    const epoch = this.enrollmentEpoch;
    const onItsConnection = (): void => {
      if (!this._welcomed || this.enrollmentEpoch !== epoch) {
        throw new Error('the connection ended before the task event was sent');
      }
    };
    // Signed in call order, on the chain every signed send takes its turn on:
    // a signature takes as long as the platform takes, and an event signed
    // sooner must not go out ahead of one sent before it. A send made before
    // the welcome waits there until the session key is registered, after
    // 001, as the Rust SDK queues commands until registration.
    let signed = null as Awaited<ReturnType<typeof this.signing.signAct>>;
    await this.enqueueSend(async () => {
      onItsConnection();
      // An event naming no task opens one, and names the server it is opened
      // on as the task's referee: the name this connection was welcomed
      // under, signed with the rest. A caller's own `act-home` stands.
      // Read as the signature reads them, under any of their spellings.
      const fields = new Set(Object.keys(actTags).map((name) => signing.strippedTagName(name)));
      const opens = !fields.has('act-id');
      const named = fields.has('act-home');
      if (opens && !named && this._serverName) {
        actTags = { ...actTags, '+freeq.at/act-home': `did:web:${this._serverName}` };
      }
      signed = await this.signing.signAct(target, actTags, eventId);
    });
    if (!signed) {
      throw new Error(
        'a task event must be signed: authenticate, register a signing key, ' +
          'and address a channel or a DID',
      );
    }
    const wireTags = {
      ...actTags,
      [signing.EVENT_ID_TAG]: eventId,
      [signing.SIG_TAG]: signed.sigTag,
    };
    // Three answers, not two: no `humanText` asks for the line these tags
    // deserve, `''` asks for no companion at all, and anything else is the
    // caller's own words.
    const humanText =
      opts.humanText ??
      signing.actLine(
        actTags['+freeq.at/act'] ?? '',
        actTags['+freeq.at/act-verb'] ?? '',
        Object.fromEntries(
          Object.entries(actTags).flatMap(([name, value]) => {
            const field = name.startsWith('+freeq.at/act-')
              ? name.slice('+freeq.at/act-'.length)
              : null;
            return field === null ? [] : [[field, value] as [string, string]];
          }),
        ),
      );
    // The companion is an ordinary message signing its own id, carrying only
    // the reference that joins it to the action — the one it names, or itself
    // when it names none.
    const ref = opts.taskId ?? actTags['+freeq.at/act-id'] ?? eventId;

    // Nothing to wait for: a session without `echo-message` is never told its
    // own event was taken, and a caller who asked for no line has none to
    // hold back. Both halves go out as they always did.
    if (!humanText || !this.ackedCaps.has('echo-message')) {
      onItsConnection();
      this.raw(format('TAGMSG', [target], wireTags));
      if (humanText) await this.writeActCompanion(target, humanText, ref);
      return eventId;
    }

    const settled = this.actAnswerChain.then(
      () => this.writeActAwaitingAnswer(target, wireTags, humanText, ref, eventId, onItsConnection),
      () => this.writeActAwaitingAnswer(target, wireTags, humanText, ref, eventId, onItsConnection),
    );
    // A refused send must not wedge every act send after it.
    this.actAnswerChain = settled.catch(() => undefined);
    await settled;
    return eventId;
  }

  /** The line beside a task event, signed as the ordinary message it is. */
  private writeActCompanion(target: string, humanText: string, ref: string): Promise<void> {
    return this.writeSignedMessage('PRIVMSG', target, humanText, { '+freeq.at/ref': ref });
  }

  /**
   * Put a task event on the wire and hold its line until the server has
   * answered for the event.
   *
   * The server gates the event and not the line, so a line sent beside a
   * refused step is prose about something that never happened — and no card
   * can ever attach to it. Throws the refusal, so the caller of `sendAct`
   * hears what the server said, and throws before writing anything when the
   * send's connection has ended (`onItsConnection`).
   */
  private async writeActAwaitingAnswer(
    target: string,
    wireTags: Record<string, string>,
    humanText: string,
    ref: string,
    eventId: string,
    onItsConnection: () => void,
  ): Promise<void> {
    onItsConnection();
    // Armed before the event goes out: the answer is a line off the same
    // socket, and the listener has to be there when it lands.
    const answer = this.actAnswer(eventId);
    this.raw(format('TAGMSG', [target], wireTags));
    const refusal = await answer;
    if (refusal) throw new Error(refusal);
    await this.writeActCompanion(target, humanText, ref);
  }

  /**
   * The server's word on a task event just sent: the refusal's words when it
   * was refused, and nothing when it was taken.
   *
   * Acceptance is our own echo of the event — matched by the id we minted,
   * either as the sender's tag or, through a server that adopts it, as the
   * msgid it was filed under. A `FAIL TAGMSG` is the refusal; it names no
   * event id, which is why only one send waits here at a time. Silence for
   * the whole window reads as taken, deliberately (see `ACT_ANSWER_WINDOW_MS`).
   */
  private actAnswer(eventId: string): Promise<string | undefined> {
    return new Promise<string | undefined>((resolve) => {
      const settle = (refusal?: string): void => {
        clearTimeout(timer);
        this.off('raw', onRaw);
        resolve(refusal);
      };
      const timer = setTimeout(() => settle(), ACT_ANSWER_WINDOW_MS);
      const onRaw = (_line: string, parsed: IRCMessage): void => {
        if (parsed.command === 'TAGMSG') {
          const id = parsed.tags?.[signing.EVENT_ID_TAG] ?? parsed.tags?.['msgid'];
          if (id === eventId) settle();
        } else if (parsed.command === 'FAIL' && parsed.params[0] === 'TAGMSG') {
          settle(parsed.params.slice(1).join(' ') || 'the server refused the task event');
        }
      };
      this.on('raw', onRaw);
    });
  }

  /**
   * Open a task and take it, returning the task's id.
   *
   * Kept as a thin wrapper over {@link sendAct}: it opens a `handoff`
   * directed at the sender's own DID and immediately accepts it, which is the
   * two-event act spelling of "I have work and I am doing it". The returned
   * id is the offer's — the id every later move on the task carries.
   *
   * @deprecated Build the tags with `actTags` and send them with `sendAct`,
   * which lets you offer work to somebody else, set a deadline, or leave the
   * offer open for anyone to claim.
   */
  async createTask(channel: string, description: string): Promise<string> {
    warnDeprecated('createTask');
    const did = this.actActor();
    const taskId = await this.sendAct(
      channel,
      signing.actTags('handoff', 'offer', undefined, did, { title: description, to: did }),
    );
    await this.sendAct(
      channel,
      signing.actTags('handoff', 'accept', taskId, did, {}),
      { taskId },
    );
    return taskId;
  }

  /**
   * Report progress on a task.
   *
   * Kept as a thin wrapper over {@link sendAct}: a `progress` step whose
   * `act-note` reads "<phase>: <summary>", the two fields the older event
   * split apart.
   *
   * @deprecated Build the tags with `actTags` and send them with `sendAct`.
   */
  async updateTask(
    channel: string,
    taskId: string,
    phase: string,
    summary: string,
  ): Promise<void> {
    warnDeprecated('updateTask');
    const did = this.actActor();
    await this.sendAct(
      channel,
      signing.actTags('handoff', 'progress', taskId, did, { note: `${phase}: ${summary}` }),
      { taskId },
    );
  }

  /**
   * Complete a task.
   *
   * Kept as a thin wrapper over {@link sendAct}: a `complete` carrying the
   * summary as `act-note` and any result URL as `act-ctx`.
   *
   * @deprecated Build the tags with `actTags` and send them with `sendAct`.
   */
  async completeTask(
    channel: string,
    taskId: string,
    summary: string,
    url?: string,
  ): Promise<void> {
    warnDeprecated('completeTask');
    const did = this.actActor();
    const fields: Record<string, string> = { note: summary };
    if (url) fields.ctx = url;
    await this.sendAct(
      channel,
      signing.actTags('handoff', 'complete', taskId, did, fields),
      { taskId },
    );
  }

  /**
   * Fail a task.
   *
   * Kept as a thin wrapper over {@link sendAct}: a `fail` carrying the error
   * as `act-note`.
   *
   * @deprecated Build the tags with `actTags` and send them with `sendAct`.
   */
  async failTask(channel: string, taskId: string, error: string): Promise<void> {
    warnDeprecated('failTask');
    const did = this.actActor();
    await this.sendAct(
      channel,
      signing.actTags('handoff', 'fail', taskId, did, { note: error }),
      { taskId },
    );
  }

  /**
   * Attach evidence to a task.
   *
   * Kept as a thin wrapper over {@link sendAct}: a `progress` carrying the
   * materials as `act-ctx` and, whenever the content can be read, a hash of
   * them as `act-ctx-h` — so what is fetched later is checkable against what
   * was signed. `evidenceType` and `summary` ride together in `act-note`, the
   * way {@link updateTask} carries its phase.
   *
   * @deprecated Build the tags with `actTags` and send them with `sendAct`,
   * hashing your own content.
   */
  async attachEvidence(
    channel: string,
    taskId: string,
    evidenceType: string,
    summary: string,
    evidence: Evidence,
  ): Promise<void> {
    warnDeprecated('attachEvidence');
    const did = this.actActor();
    const { reference, hash } = await resolveEvidence(evidence);
    const fields: Record<string, string> = { note: `${evidenceType}: ${summary}` };
    if (reference) fields.ctx = reference;
    if (hash) fields['ctx-h'] = hash;
    await this.sendAct(
      channel,
      signing.actTags('handoff', 'progress', taskId, did, fields),
      { taskId },
    );
  }

  /** The DID a wrapper's events act as. An act event must name its actor,
   *  and a session that never authenticated has none to name. */
  private actActor(): string {
    const did = this.signing.getSigningDid();
    if (!did) {
      throw new Error(
        'a task event must be signed: authenticate, register a signing key, ' +
          'and address a channel or a DID',
      );
    }
    return did;
  }

  // ── Spawning (Phase 4) ──

  /** Submit an agent manifest (base64-encoded TOML). */
  submitManifest(tomlContent: string): void {
    const bytes = new TextEncoder().encode(tomlContent);
    const b64 = btoa(String.fromCharCode(...bytes));
    this.raw(`AGENT MANIFEST ${b64}`);
  }

  /** Spawn a child agent in a channel. */
  spawnAgent(
    channel: string,
    nick: string,
    capabilities: string[],
    ttlSeconds?: number,
    taskRef?: string,
  ): void {
    let params = `nick=${nick}`;
    if (capabilities.length > 0) params += `;capabilities=${capabilities.join(',')}`;
    if (ttlSeconds !== undefined) params += `;ttl=${ttlSeconds}`;
    if (taskRef) params += `;task=${taskRef}`;
    this.raw(`AGENT SPAWN ${channel} :${params}`);
  }

  /** Despawn a child agent (parent only). */
  despawnAgent(nick: string): void {
    this.raw(`AGENT DESPAWN ${nick}`);
  }

  /** Send a message attributed to a spawned child agent. */
  sendAsChild(childNick: string, channel: string, text: string): void {
    this.raw(`AGENT MSG ${childNick} ${channel} :${text}`);
  }

  // ── Economics (Phase 5) ──

  /** Submit a spend record for the current action.
   *  (Server emits a `budget_exceeded` governance TAGMSG to us if this
   *  spend pushes us past the per-agent budget cap.) */
  submitSpend(
    channel: string,
    amount: number,
    unit: string,
    description: string,
    taskRef?: string,
  ): void {
    let params = `amount=${amount.toFixed(6)};unit=${unit};desc=${description}`;
    if (taskRef) params += `;task=${taskRef}`;
    this.raw(`SPEND ${channel} :${params}`);
  }

  /** Set a per-agent budget on a channel (op only). */
  setBudget(
    channel: string,
    maxAmount: number,
    unit: string,
    period: string,
    sponsorDid: string,
  ): void {
    this.raw(`BUDGET ${channel} :max=${maxAmount};unit=${unit};period=${period};sponsor=${sponsorDid}`);
  }

  /** Query channel budget state (server replies with snapshot). */
  requestBudget(channel: string): void {
    this.raw(`BUDGET ${channel}`);
  }
}

/**
 * The mutation a TAGMSG's tags describe: the kind, the root msgid it acts on,
 * and — for reactions — the emoji.
 *
 * Both spellings of every tag, and the same three shapes the Rust SDK and the
 * server read, so what one signs is what the others rebuild. `null` for every
 * other TAGMSG: typing, AV signalling and presence assert nothing durable
 * under a user's name, so there is nothing for a signature to be evidence of.
 */
function mutationIn(
  tags: Record<string, string>,
): { kind: 'delete' | 'react' | 'unreact'; subject?: string; emoji?: string } | null {
  const subject = tags['+reply'] ?? tags['+draft/reply'];
  const deleted = tags['+draft/delete'] ?? tags['+delete'];
  if (deleted) return { kind: 'delete', subject: deleted };
  const react = tags['+react'] ?? tags['+draft/react'];
  if (react) return { kind: 'react', subject, emoji: react };
  const unreact = tags['+freeq.at/unreact'];
  if (unreact) return { kind: 'unreact', subject, emoji: unreact };
  return null;
}

/** ULID shape: 26 characters of uppercase Crockford base32. What a server
 *  checks before it will adopt a client-minted id as an event's own. */
function isUlid(id: string): boolean {
  return /^[0-9A-HJKMNP-TV-Z]{26}$/.test(id);
}

/** Generate a coordination event ID. Format mirrors Rust SDK
 *  (millis-hex + 16 random hex chars). Not a ULID. */
function mintEventId(): string {
  const millis = Date.now().toString(16).padStart(13, '0');
  const r1 = Math.floor(Math.random() * 0xffffffff).toString(16).padStart(8, '0');
  const r2 = Math.floor(Math.random() * 0xffffffff).toString(16).padStart(8, '0');
  return millis + r1 + r2;
}

/** Whether two key pairs hold the same public key. */
async function samePublicKey(a: CryptoKeyPair, b: CryptoKeyPair): Promise<boolean> {
  if (a === b) return true;
  const [ra, rb] = await Promise.all([
    crypto.subtle.exportKey('raw', a.publicKey),
    crypto.subtle.exportKey('raw', b.publicKey),
  ]);
  const [x, y] = [new Uint8Array(ra), new Uint8Array(rb)];
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

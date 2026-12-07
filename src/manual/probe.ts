// Connections to mail servers a user names by hand (manual/servers.ts): the
// login that proves them, the check of one server before it is named, and
// the question whether a server answers at all, asked without any
// credential. At most MAX_DIALS such connections run at once, across all
// requests; each waits for a free one.
import type { ImapFlow } from "imapflow";
import type { Credentials } from "../auth/credentials.js";
import { DiscoveryRefusal, hostAllowed, resolvePublicAddress } from "../auth/discovery.js";
import { imapErrorDetails, isCredentialRefusal, openImap } from "../imap/client.js";
import { verifySmtp } from "../smtp/submit.js";
import { log } from "../util/log.js";
import type { ProviderConfig } from "../util/config.js";
import { reachable } from "./reach.js";
import { manualProvider, type ManualServers, type ServerEntry } from "./servers.js";

/** Each phase of a login at a named server: connect, greeting, TLS, login. */
export const PROBE_TIMEOUT_MS = 15_000;
const MAX_DIALS = 16;

export type Service = "imap" | "smtp";
/** What a check of one server found. */
export type CheckResult = "ok" | "refused" | "unreachable" | "not_public";
/** Why named servers can't be used, as the answer to send. */
export interface ProbeFailure {
  ok: false;
  status: 401 | 422 | 502;
  reason: string;
}

let dials = 0;
const waiting: (() => void)[] = [];

/** Run `fn` holding one of the MAX_DIALS connections; a released one goes straight to the next waiter. */
async function withDial<T>(fn: () => Promise<T>): Promise<T> {
  if (dials < MAX_DIALS) dials++;
  else await new Promise<void>((resolve) => waiting.push(resolve));
  try {
    return await fn();
  } finally {
    const next = waiting.shift();
    if (next) next();
    else dials--;
  }
}

/** The answer for a failed connection to a named server. */
function failure(service: Service, e: unknown): ProbeFailure {
  const err = e as { preauth?: unknown; code?: unknown; responseCode?: unknown };
  // A greeting that lets anyone in proves nothing about the password: refused as well.
  const refused = service === "imap" ? !!err.preauth || isCredentialRefusal(e) : err.code === "EAUTH" && err.responseCode === 535;
  if (e instanceof DiscoveryRefusal && !/does not resolve|timed out/.test(e.message)) {
    return { ok: false, status: 422, reason: `${service}_not_public` };
  }
  if (refused) return { ok: false, status: 401, reason: `${service}_refused` };
  return { ok: false, status: 502, reason: `${service}_unreachable` };
}

/**
 * Log in at the named IMAP server, then at the SMTP submission server. The
 * IMAP session on success, kept open for the account's pool; else the answer
 * to send. Nothing is kept here.
 */
export async function proveServers(
  servers: ManualServers,
  creds: Credentials,
  allowedHosts: string[],
): Promise<{ ok: true; name: string; provider: ProviderConfig; session: ImapFlow } | ProbeFailure> {
  for (const service of ["imap", "smtp"] as const) {
    if (!hostAllowed(servers[service].host, allowedHosts)) return { ok: false, status: 422, reason: `${service}_not_public` };
  }
  const { name, provider } = manualProvider(servers);
  let session: ImapFlow;
  try {
    session = await withDial(() => openImap({ provider, creds, timeoutMs: PROBE_TIMEOUT_MS }));
  } catch (e) {
    const failed = failure("imap", e);
    if (failed.status !== 401) log.warn({ ...imapErrorDetails(e), provider: name }, "hand-named IMAP server: no login");
    return failed;
  }
  try {
    await withDial(() => verifySmtp(provider, creds, PROBE_TIMEOUT_MS));
  } catch (e) {
    session.close();
    const failed = failure("smtp", e);
    if (failed.status !== 401) log.warn({ err: (e as Error).message, provider: name }, "hand-named SMTP server: no login");
    return failed;
  }
  return { ok: true, name, provider, session };
}

/** Log in at one named server and leave: nothing is kept. */
export async function checkServer(service: Service, entry: ServerEntry, creds: Credentials, allowedHosts: string[]): Promise<CheckResult> {
  if (!hostAllowed(entry.host, allowedHosts)) return "not_public";
  const { provider } = manualProvider({ imap: entry, smtp: entry });
  try {
    await withDial(async () => {
      if (service === "imap") (await openImap({ provider, creds, timeoutMs: PROBE_TIMEOUT_MS })).close();
      else await verifySmtp(provider, creds, PROBE_TIMEOUT_MS);
    });
    return "ok";
  } catch (e) {
    const { status } = failure(service, e);
    return status === 422 ? "not_public" : status === 401 ? "refused" : "unreachable";
  }
}

/**
 * Does `entry` answer at its checked address, without any credential: a TLS
 * handshake with a certificate valid for its name for implicit TLS, a TCP
 * connection for STARTTLS (whose upgrade needs the mail protocol). Nothing
 * is dialled once `signal` is aborted.
 */
export async function answers(entry: ServerEntry, allowedHosts: string[], signal: AbortSignal): Promise<boolean> {
  if (!hostAllowed(entry.host, allowedHosts)) return false;
  return withDial(async () => {
    if (signal.aborted) return false;
    try {
      const { address } = await resolvePublicAddress(entry.host);
      if (signal.aborted) return false;
      return await reachable(entry.host, address, entry.port, entry.security === "ssl");
    } catch {
      return false;
    }
  });
}

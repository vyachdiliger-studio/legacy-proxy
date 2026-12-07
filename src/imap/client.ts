import { ImapFlow } from "imapflow";
import type { Credentials } from "../auth/credentials.js";
import { connectHost } from "../auth/discovery.js";
import { assertTransport, loginName, transportOf } from "../auth/providers.js";
import type { ProviderConfig } from "../util/config.js";
import { log } from "../util/log.js";

export interface ImapConnOpts {
  provider: ProviderConfig;
  creds: Credentials;
  /**
   * For a probe of servers a user named (manual/servers.ts): the whole connect
   * and login must end within this time, and a PREAUTH greeting (a session
   * without the password checked) is refused.
   */
  timeoutMs?: number;
}

const MANUAL_TIMEOUT_MS = 15_000;

export async function openImap(opts: ImapConnOpts): Promise<ImapFlow> {
  const { provider, creds } = opts;
  let auth: { user: string; pass?: string; accessToken?: string };
  const user = loginName(provider.imap, creds.username);
  if (creds.mech === "XOAUTH2" && creds.accessToken) {
    auth = { user, accessToken: creds.accessToken };
  } else if (creds.password) {
    auth = { user, pass: creds.password };
  } else {
    throw new Error("openImap: no credentials supplied");
  }
  // Refuse a plain connection the provider entry does not allow, and make
  // STARTTLS a requirement when the entry asks for it: imapflow then fails the
  // connect, before any credential is sent, if the server does not offer it.
  assertTransport("imap", provider.imap);
  const { secure, starttls } = transportOf("imap", provider.imap);
  const target = await connectHost(provider, provider.imap);
  // Servers a user named are always held to a deadline and must log in with the password.
  const timeoutMs = opts.timeoutMs ?? (provider.manual ? MANUAL_TIMEOUT_MS : undefined);
  const client = new ImapFlow({
    host: target.host,
    ...(target.servername ? { servername: target.servername } : {}),
    port: provider.imap.port,
    secure,
    ...(starttls ? { doSTARTTLS: true } : {}),
    auth,
    logger: imapflowLogger,
    ...(timeoutMs ? { emitLogs: true, connectionTimeout: timeoutMs, greetingTimeout: timeoutMs } : {}),
  });
  // imapflow reports a socket timeout or reset as an 'error' event, and an
  // EventEmitter with no listener throws it from a timer: an uncaught
  // exception with no frame of ours in it (#25). The pool and the IDLE worker
  // add listeners that act on the error; this one only keeps every client,
  // the short-lived auth probes included, from having none.
  client.on("error", (err: unknown) => {
    log.debug({ host: provider.imap.host, ...imapErrorDetails(err) }, "imap connection error");
  });
  if (!timeoutMs) {
    await client.connect();
    log.debug({ host: provider.imap.host, mech: creds.mech }, "imap connected");
    return client;
  }
  // With emitLogs, imapflow emits its log entries as "log" events (not in its
  // typings): "User authenticated" follows a LOGIN or AUTHENTICATE it sent,
  // while a PREAUTH greeting opens the session without one.
  let loggedIn = false;
  (client as unknown as NodeJS.EventEmitter).on("log", (entry: { src?: string; msg?: string }) => {
    if (entry.src === "auth" && entry.msg === "User authenticated") loggedIn = true;
  });
  let deadline: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      client.connect(),
      new Promise<never>((_, reject) => {
        deadline = setTimeout(() => {
          client.close();
          reject(Object.assign(new Error("IMAP connect timed out"), { code: "ETIMEDOUT" }));
        }, timeoutMs);
      }),
    ]);
  } catch (e) {
    client.close();
    throw e;
  } finally {
    clearTimeout(deadline);
  }
  if (!loggedIn) {
    client.close();
    throw Object.assign(new Error("PREAUTH greeting: the password was not checked"), { authenticationFailed: true, preauth: true });
  }
  return client;
}

// imapflow reports a failed MOVE or COPY only by returning false and logging
// the error. Keep its warnings so the server's NO text reaches our log; the
// rest of its logging stays off, as before.
const imapflowLogger = {
  debug: () => {},
  info: () => {},
  error: () => {},
  warn: (obj: { msg?: string; err?: unknown; cid?: string }) =>
    log.warn({ cid: obj?.cid, ...(obj?.err ? imapErrorDetails(obj.err) : {}) }, obj?.msg ?? "imap command failed"),
};

export async function withMailbox<T>(
  client: ImapFlow,
  path: string,
  fn: (lock: { release: () => void }) => Promise<T>,
): Promise<T> {
  const lock = await client.getMailboxLock(path);
  try {
    return await fn({ release: () => lock.release() });
  } finally {
    lock.release();
  }
}

// Response codes (RFC 5530) a server gives to a login it cannot serve right
// now. imapflow flags every NO to LOGIN/AUTHENTICATE as an authentication
// failure; these mean "try again later", not "wrong credentials". Stalwart
// answers a store error during the login with CONTACTADMIN.
const TEMPORARY_LOGIN_CODES = new Set(["UNAVAILABLE", "SERVERBUG", "INUSE", "LIMIT", "CONTACTADMIN"]);

/**
 * True when the mail server refused the credentials themselves, as opposed to
 * a connection that failed or a server that asks to try again later.
 */
export function isCredentialRefusal(e: unknown): boolean {
  const err = e as { authenticationFailed?: unknown; serverResponseCode?: unknown } | null;
  if (!err || err.authenticationFailed !== true) return false;
  const code = typeof err.serverResponseCode === "string" ? err.serverResponseCode.toUpperCase() : "";
  return !TEMPORARY_LOGIN_CODES.has(code);
}

// The server's side of a failed IMAP command. imapflow puts the tagged NO/BAD
// text on the error object; without it the log only says "Command failed".
export function imapErrorDetails(e: unknown): Record<string, unknown> {
  const err = e as {
    message?: string;
    responseText?: string;
    responseStatus?: string;
    serverResponseCode?: string;
    code?: string;
  };
  return {
    err: err?.message ?? String(e),
    responseStatus: err?.responseStatus,
    responseText: err?.responseText,
    serverResponseCode: err?.serverResponseCode,
    code: err?.code,
  };
}

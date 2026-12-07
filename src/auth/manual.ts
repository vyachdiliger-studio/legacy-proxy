// Mail servers a user names by hand, for an address whose domain no provider
// serves and discovery finds nothing for (as mail clients ask when they can't
// find a server). `/api/login` takes them in `servers`; the proxy logs in at
// both before it keeps them.
//
// The proxy is public, so what a user names is untrusted:
//
// - Only encrypted connections: IMAP with implicit TLS or STARTTLS, SMTP
//   submission the same, certificates verified for the host name.
// - Every host must be a plain host name resolving to public addresses only,
//   and every connection goes to the address checked at that moment
//   (connectHost), as for a discovered provider.
// - Servers named for an address serve that address only, and only with the
//   credentials they were proved with (the credentials' tag): nobody can
//   point someone else's address at a server of their choosing. Another
//   password, or other servers, need a new login with servers.
// - The provider's key is `manual:<hash of the servers>`, so other servers
//   for the same address are another account, with nothing cached shared.
import crypto from "node:crypto";
import { domainToASCII } from "node:url";
import { plainHostName, type ProviderConfig } from "../util/config.js";

/** Account kinds of hand-named providers start with this, followed by a hash of the servers. */
export const MANUAL_PREFIX = "manual:";

export type Security = "ssl" | "starttls";

export interface ServerEntry {
  host: string;
  port: number;
  security: Security;
}

export interface ManualServers {
  imap: ServerEntry;
  smtp: ServerEntry;
}

/** The servers of a `/api/login` body, or a reason they can't be used. */
export function parseManualServers(value: unknown): ManualServers | { error: string } {
  if (!value || typeof value !== "object" || Array.isArray(value)) return { error: "invalid_servers" };
  const v = value as Record<string, unknown>;
  const entry = (raw: unknown, service: "imap" | "smtp"): ServerEntry | { error: string } => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { error: `invalid_${service}` };
    const e = raw as Record<string, unknown>;
    const ascii = typeof e.host === "string" && e.host.length <= 253 ? domainToASCII(e.host.trim().toLowerCase()) : "";
    const host = ascii ? plainHostName(ascii) : null;
    if (!host) return { error: `invalid_${service}_host` };
    if (typeof e.port !== "number" || !Number.isInteger(e.port) || e.port < 1 || e.port > 65535) {
      return { error: `invalid_${service}_port` };
    }
    if (e.security !== "ssl" && e.security !== "starttls") return { error: `invalid_${service}_security` };
    return { host, port: e.port, security: e.security };
  };
  const imap = entry(v.imap, "imap");
  if ("error" in imap) return imap;
  const smtp = entry(v.smtp, "smtp");
  if ("error" in smtp) return smtp;
  return { imap, smtp };
}

const transport = (s: ServerEntry) => ({ host: s.host, port: s.port, secure: s.security === "ssl", starttls: s.security === "starttls" });

/** The provider entry and its key for `servers`. */
export function manualProvider(servers: ManualServers): { name: string; provider: ProviderConfig } {
  const canonical = JSON.stringify([servers.imap.host, servers.imap.port, servers.imap.security, servers.smtp.host, servers.smtp.port, servers.smtp.security]);
  const hash = crypto.createHash("sha256").update(canonical).digest("hex").slice(0, 16);
  return {
    name: `${MANUAL_PREFIX}${hash}`,
    provider: {
      imap: transport(servers.imap),
      smtp: transport(servers.smtp),
      sieve: null,
      carddav: null,
      auth: { mech: ["PLAIN", "LOGIN"] },
      manual: true,
    },
  };
}

/**
 * A hand-named provider read back from the database, checked as a login
 * would check it now, or null. Its key must be the hash of its servers.
 */
export function storedManualProvider(name: string, json: string): ProviderConfig | null {
  let p: Record<string, unknown>;
  try {
    p = JSON.parse(json) as Record<string, unknown>;
  } catch {
    return null;
  }
  const back = (e: unknown): ServerEntry | null => {
    if (!e || typeof e !== "object") return null;
    const { host, port, secure, starttls } = e as Record<string, unknown>;
    if (typeof secure !== "boolean" || starttls !== !secure) return null;
    return { host: host as string, port: port as number, security: secure ? "ssl" : "starttls" };
  };
  const imap = back(p.imap);
  const smtp = back(p.smtp);
  if (!imap || !smtp) return null;
  const parsed = parseManualServers({ imap, smtp });
  if ("error" in parsed) return null;
  const made = manualProvider(parsed);
  return made.name === name ? made.provider : null;
}

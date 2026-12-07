import type { FastifyInstance, FastifyReply } from "fastify";
import { hostAllowed } from "../auth/discovery.js";
import type { LoginLimiter } from "../auth/loginLimit.js";
import { answers, checkServer, type CheckResult, type Service } from "./probe.js";
import { parseServerEntry, type ServerEntry } from "./servers.js";

/** Servers per service a find may ask; a check with a password goes to one. */
const MAX_FOUND = 6;
/** How long a find may ask its servers whether they answer, in all. */
const FIND_TIMEOUT_MS = 20_000;

type Result = CheckResult | "reachable";

/** A check with the password: one server per service. A find: several, and no password. */
type CheckBody =
  | { find: false; username: string; password: string; lists: Partial<Record<Service, ServerEntry[]>> }
  | { find: true; username: string; lists: Partial<Record<Service, ServerEntry[]>> };

/** The body of a check when every field is as expected, else the error to answer 400 with. */
function parseCheckBody(body: unknown, maxUsername: number, maxSecret: number): CheckBody | { error: string } {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { error: "invalid request" };
  const b = body as Record<string, unknown>;
  if (b.find !== undefined && typeof b.find !== "boolean") return { error: "invalid request" };
  const find = b.find === true;
  if (typeof b.username !== "string" || !b.username || b.username.length > maxUsername) return { error: "invalid request" };
  if (find ? b.password !== undefined : typeof b.password !== "string" || !b.password || b.password.length > maxSecret) {
    return { error: "invalid request" };
  }
  const lists: Partial<Record<Service, ServerEntry[]>> = {};
  for (const service of ["imap", "smtp"] as const) {
    const raw = b[service];
    if (raw === undefined) continue;
    if (!Array.isArray(raw) || raw.length === 0 || raw.length > (find ? MAX_FOUND : 1)) return { error: `invalid_${service}` };
    const entries: ServerEntry[] = [];
    for (const item of raw) {
      const entry = parseServerEntry(item, service);
      if ("error" in entry) return entry;
      entries.push(entry);
    }
    lists[service] = entries;
  }
  if (!lists.imap && !lists.smtp) return { error: "invalid request" };
  return find ? { find, username: b.username, lists } : { find, username: b.username, password: b.password as string, lists };
}

export async function registerManualRoutes(
  app: FastifyInstance,
  options: {
    logins: LoginLimiter;
    allowedHosts: string[];
    maxUsernameLength: number;
    maxSecretLength: number;
    /** True when a provider serves the address: nothing is named for it. */
    serves(username: string): Promise<boolean>;
    /** True for a secret of the Gmail bridge, which never goes to a mail server. */
    bridgeSecret(secret: string): boolean;
    sendLimited(reply: FastifyReply, gate: { status: 429 | 503; retryAfterSec: number; error?: string }): FastifyReply;
  },
): Promise<void> {
  const { logins, allowedHosts } = options;

  app.post("/api/check-servers", async (req, reply) => {
    const body = parseCheckBody(req.body, options.maxUsernameLength, options.maxSecretLength);
    if ("error" in body) return reply.code(400).send({ error: body.error });
    const { username, lists } = body;
    if (!body.find && options.bridgeSecret(body.password)) return reply.code(401).send({ error: "auth failed" });

    const gate = await logins.begin(req.ip, username);
    if (!gate.ok) return options.sendLimited(reply, gate);
    let outcome: "refused" | "error" = "refused";
    // A find stops at FIND_TIMEOUT_MS: what has not answered by then is unreachable, and nothing more is dialled.
    const timeUp = new AbortController();
    let timer: NodeJS.Timeout | undefined;
    const late = body.find
      ? new Promise<"late">((resolve) => {
          timer = setTimeout(() => resolve("late"), FIND_TIMEOUT_MS);
        })
      : null;
    try {
      if (await options.serves(username)) {
        outcome = "error";
        return reply.code(409).send({ error: "mail server known", reason: "mail_server_known" });
      }
      const key = (e: ServerEntry) => `${e.host}:${e.port}:${e.security}`;
      const one = async (service: Service, e: ServerEntry): Promise<Result> => {
        if (!hostAllowed(e.host, allowedHosts)) return "not_public";
        if (!body.find) return checkServer(service, e, { mech: "PLAIN", username, password: body.password }, allowedHosts);
        const reached = await Promise.race([answers(e, allowedHosts, timeUp.signal), late!]);
        return reached === true ? "reachable" : "unreachable";
      };
      const answer: Partial<Record<Service, Result[]>> = {};
      await Promise.all(
        (["imap", "smtp"] as const).map(async (service) => {
          const entries = lists[service];
          if (!entries) return;
          const distinct = [...new Map(entries.map((e) => [key(e), e])).values()];
          const results = await Promise.all(distinct.map((e) => one(service, e)));
          const byKey = new Map(distinct.map((e, i) => [key(e), results[i]!]));
          answer[service] = entries.map((e) => byKey.get(key(e))!);
        }),
      );
      // Passed by servers the user named, not a sign-in here: no failed sign-in is cleared.
      if (Object.values(answer).every((list) => list?.includes(body.find ? "reachable" : "ok"))) outcome = "error";
      return answer;
    } finally {
      clearTimeout(timer);
      timeUp.abort();
      gate.finish(outcome);
    }
  });
}

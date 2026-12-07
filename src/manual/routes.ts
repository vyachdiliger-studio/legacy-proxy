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

/**
 * POST /api/check-servers: servers a user names by hand, checked before
 * they are named. `{ username, password, imap?: [server], smtp?: [server] }`,
 * one server each, is logged in at, each result ok, refused, unreachable or
 * not_public. `{ username, find: true, imap?: [...], smtp?: [...] }`, up to
 * MAX_FOUND each and no password, only asks each server whether it answers,
 * each result reachable, unreachable or not_public. Answers `{ imap?, smtp? }`
 * in the order given; duplicates are asked once; nothing is kept. One check
 * takes one login slot, clears no failed login, and counts as one unless
 * every list had a server that passed.
 */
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
    const b = (req.body ?? {}) as Record<string, unknown>;
    const { username, password } = b;
    if (b.find !== undefined && typeof b.find !== "boolean") return reply.code(400).send({ error: "invalid request" });
    const find = b.find === true;
    if (typeof username !== "string" || !username || username.length > options.maxUsernameLength) {
      return reply.code(400).send({ error: "invalid request" });
    }
    if (find ? password !== undefined : typeof password !== "string" || !password || password.length > options.maxSecretLength) {
      return reply.code(400).send({ error: "invalid request" });
    }
    if (!find && options.bridgeSecret(password as string)) return reply.code(401).send({ error: "auth failed" });
    const lists: Partial<Record<Service, ServerEntry[]>> = {};
    for (const service of ["imap", "smtp"] as const) {
      const raw = b[service];
      if (raw === undefined) continue;
      if (!Array.isArray(raw) || raw.length === 0 || raw.length > (find ? MAX_FOUND : 1)) {
        return reply.code(400).send({ error: `invalid_${service}` });
      }
      const entries: ServerEntry[] = [];
      for (const item of raw) {
        const entry = parseServerEntry(item, service);
        if ("error" in entry) return reply.code(400).send({ error: entry.error });
        entries.push(entry);
      }
      lists[service] = entries;
    }
    if (!lists.imap && !lists.smtp) return reply.code(400).send({ error: "invalid request" });

    const gate = await logins.begin(req.ip, username);
    if (!gate.ok) return options.sendLimited(reply, gate);
    let outcome: "refused" | "error" = "refused";
    const timeUp = new AbortController();
    try {
      if (await options.serves(username)) {
        outcome = "error";
        return reply.code(409).send({ error: "mail server known", reason: "mail_server_known" });
      }
      const late = new Promise<"late">((resolve) => setTimeout(() => resolve("late"), FIND_TIMEOUT_MS).unref());
      const key = (e: ServerEntry) => `${e.host}:${e.port}:${e.security}`;
      const one = async (service: Service, e: ServerEntry): Promise<Result> => {
        if (!hostAllowed(e.host, allowedHosts)) return "not_public";
        if (!find) return checkServer(service, e, { mech: "PLAIN", username, password: password as string }, allowedHosts);
        const reached = await Promise.race([answers(e, allowedHosts, timeUp.signal), late]);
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
      if (Object.values(answer).every((list) => list?.includes(find ? "reachable" : "ok"))) outcome = "error";
      return answer;
    } finally {
      timeUp.abort();
      gate.finish(outcome);
    }
  });
}

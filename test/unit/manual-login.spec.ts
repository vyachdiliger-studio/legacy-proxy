// Mail servers named by hand at /api/login for an address no provider serves:
// proved at IMAP and SMTP, kept for that address and those credentials only,
// used by HTTP Basic logins after that and after a restart. imapflow,
// nodemailer and DNS are replaced by recorders; nothing leaves the machine.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { FastifyInstance } from "fastify";
import { manualProvider, parseManualServers, storedManualProvider } from "../../src/manual/servers.js";

const imapOptions: Record<string, unknown>[] = [];
vi.mock("imapflow", () => ({
  ImapFlow: class {
    constructor(private opts: Record<string, unknown>) {
      imapOptions.push(opts);
    }
    private listeners: Record<string, ((entry: unknown) => void)[]> = {};
    on(event: string, fn: (entry: unknown) => void) {
      (this.listeners[event] ??= []).push(fn);
    }
    async connect() {
      // Like imapflow with emitLogs: "User authenticated" after a LOGIN, nothing after a PREAUTH greeting.
      if (this.opts.servername === "preauth.example") return;
      if (this.opts.servername === "down.example.net") throw Object.assign(new Error("connect ETIMEDOUT"), { code: "ETIMEDOUT" });
      if ((this.opts.auth as { pass?: string }).pass !== "pw") {
        throw Object.assign(new Error("Authentication failed"), { authenticationFailed: true });
      }
      for (const fn of this.listeners.log ?? []) fn({ src: "auth", msg: "User authenticated" });
    }
    async logout() {}
    close() {}
  },
}));

// The submission check: an SMTP connection that must log in (AUTH).
const smtpOptions: Record<string, unknown>[] = [];
vi.mock("nodemailer/lib/smtp-connection/index.js", () => ({
  default: class {
    authenticated = false;
    constructor(private opts: Record<string, unknown>) {
      smtpOptions.push(opts);
    }
    on() {}
    connect(done: () => void) {
      setImmediate(done);
    }
    login(auth: { pass: string }, done: (err?: Error) => void) {
      if (this.opts.servername === "smtp.noauth.example") return done(Object.assign(new Error("Command not recognized"), { code: "EAUTH", responseCode: 502 }));
      if (auth.pass !== "pw" || this.opts.servername === "smtp.wrong.example") {
        return done(Object.assign(new Error("Invalid login"), { code: "EAUTH", responseCode: 535 }));
      }
      this.authenticated = true;
      done();
    }
    close() {}
  },
}));

const answers: Record<string, string[]> = {
  "imap.own.example": ["203.0.114.20"],
  "smtp.own.example": ["203.0.114.21"],
  "smtp.wrong.example": ["203.0.114.22"],
  "smtp.noauth.example": ["203.0.114.24"],
  "preauth.example": ["203.0.114.25"],
  "down.example.net": ["203.0.114.23"],
  "intranet.example": ["10.0.0.5"],
};
vi.mock("node:dns/promises", () => {
  const lookup = async (host: string) => {
    const list = answers[host];
    if (!list?.length) throw Object.assign(new Error(`ENOTFOUND ${host}`), { code: "ENOTFOUND" });
    return list.map((address) => ({ address, family: 4 }));
  };
  class Resolver {
    async resolveSrv(): Promise<never> {
      throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
    }
    async resolveMx(): Promise<never> {
      throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
    }
  }
  return { default: { lookup, Resolver }, lookup, Resolver };
});

// Which servers answer without a credential (the first step of find).
const reachableHosts = new Set(["imap.own.example", "smtp.own.example", "smtp.wrong.example", "down.example.net"]);
const reached: string[] = [];
vi.mock("../../src/manual/reach.js", () => ({
  reachable: async (host: string) => {
    reached.push(host);
    return reachableHosts.has(host);
  },
}));

let app: FastifyInstance;
let dir: string;

const own = { imap: { host: "imap.own.example", port: 993, security: "ssl" }, smtp: { host: "smtp.own.example", port: 587, security: "starttls" } };
const basic = (user: string, pass: string) => "Basic " + Buffer.from(`${user}:${pass}`).toString("base64");
let ip = 10;
const login = (payload: Record<string, unknown>) =>
  app.inject({ method: "POST", url: "/api/login", payload, remoteAddress: `192.0.2.${ip++}` });

async function start(): Promise<void> {
  vi.resetModules();
  ({ app } = (await import("../../src/server.js")) as unknown as { app: FastifyInstance });
  await app.ready();
}

beforeAll(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "legacy-proxy-manual-"));
  const providers = {
    posteo: {
      domains: ["posteo.de"],
      imap: { host: "imap.posteo.de", port: 993, secure: true },
      smtp: { host: "smtp.posteo.de", port: 465, secure: true },
      sieve: null,
      carddav: null,
      auth: { mech: ["PLAIN"] },
    },
  };
  fs.writeFileSync(path.join(dir, "providers.json"), JSON.stringify(providers));
  Object.assign(process.env, {
    PORT: "0",
    LISTEN_HOST: "127.0.0.1",
    PUBLIC_URL: "http://127.0.0.1",
    DATA_DIR: dir,
    PROVIDERS_FILE: path.join(dir, "providers.json"),
    DEFAULT_PROVIDER: "none",
    DISCOVERY: "srv",
    MANUAL_SERVERS: "on",
    VAULT_KEY: crypto.randomBytes(32).toString("base64"),
    SESSION_HMAC_KEY: crypto.randomBytes(32).toString("base64"),
    LOG_LEVEL: "silent",
  });
  delete process.env.GMAIL_OAUTH_CLIENT_FILE;
  await start();
}, 60_000);

afterAll(async () => {
  await app?.close();
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    /* left for the OS temp cleanup */
  }
});

describe("servers named by hand", () => {
  it("are parsed strictly: plain host names, a port, ssl or starttls", () => {
    expect(parseManualServers(own)).toEqual(own);
    expect(parseManualServers({ ...own, imap: { ...own.imap, host: "IMAP.Own.Example." } })).toEqual(own);
    expect(parseManualServers({ ...own, imap: { ...own.imap, host: "10.0.0.1" } })).toEqual({ error: "invalid_imap_host" });
    expect(parseManualServers({ ...own, imap: { ...own.imap, host: "localhost" } })).toEqual({ error: "invalid_imap_host" });
    expect(parseManualServers({ ...own, smtp: { ...own.smtp, port: 70000 } })).toEqual({ error: "invalid_smtp_port" });
    expect(parseManualServers({ ...own, imap: { ...own.imap, port: 22 } })).toEqual({ error: "invalid_imap_port" });
    expect(parseManualServers({ ...own, smtp: { ...own.smtp, security: "none" } })).toEqual({ error: "invalid_smtp_security" });
    expect(parseManualServers("x")).toEqual({ error: "invalid_servers" });
  });

  it("are kept under a key made from the servers, and read back only under it", () => {
    const { name, provider } = manualProvider(parseManualServers(own) as never);
    expect(name).toMatch(/^manual:[0-9a-f]{64}$/);
    expect(provider).toMatchObject({ imap: { host: "imap.own.example", secure: true }, smtp: { port: 587, secure: false, starttls: true }, manual: true });
    expect(storedManualProvider(name, JSON.stringify(provider))).toEqual(provider);
    expect(storedManualProvider("manual:0000000000000000", JSON.stringify(provider))).toBeNull();
  });

  it("an address no provider serves is answered with the reason, so a client can ask for servers", async () => {
    const res = await app.inject({ method: "GET", url: "/jmap/session", headers: { authorization: basic("ann@own.example", "pw") } });
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ error: "unauthorized", reason: "no_mail_server" });
  });

  it("are refused where a provider serves the address", async () => {
    const res = await login({ username: "a@posteo.de", password: "pw", servers: own });
    expect(res.statusCode).toBe(409);
    expect(res.json().reason).toBe("mail_server_known");
  });

  it("say which server failed and why, keeping nothing", async () => {
    const wrongPw = await login({ username: "ann@own.example", password: "nope", servers: own });
    expect([wrongPw.statusCode, wrongPw.json().reason]).toEqual([401, "imap_refused"]);
    const smtp = await login({ username: "ann@own.example", password: "pw", servers: { ...own, smtp: { host: "smtp.wrong.example", port: 465, security: "ssl" } } });
    expect([smtp.statusCode, smtp.json().reason]).toEqual([401, "smtp_refused"]);
    const down = await login({ username: "ann@own.example", password: "pw", servers: { ...own, imap: { host: "down.example.net", port: 993, security: "ssl" } } });
    expect([down.statusCode, down.json().reason]).toEqual([502, "imap_unreachable"]);
    const inside = await login({ username: "ann@own.example", password: "pw", servers: { ...own, imap: { host: "intranet.example", port: 993, security: "ssl" } } });
    expect([inside.statusCode, inside.json().reason]).toEqual([422, "imap_not_public"]);
    const preauth = await login({ username: "ann@own.example", password: "pw", servers: { ...own, imap: { host: "preauth.example", port: 993, security: "ssl" } } });
    expect([preauth.statusCode, preauth.json().reason]).toEqual([401, "imap_refused"]);
    const noauth = await login({ username: "ann@own.example", password: "pw", servers: { ...own, smtp: { host: "smtp.noauth.example", port: 587, security: "starttls" } } });
    expect([noauth.statusCode, noauth.json().reason]).toEqual([502, "smtp_unreachable"]);
    const bad = await login({ username: "ann@own.example", password: "pw", servers: { imap: own.imap } });
    expect([bad.statusCode, bad.json().error]).toEqual([400, "invalid_smtp"]);
    const still = await app.inject({ method: "GET", url: "/jmap/session", headers: { authorization: basic("ann@own.example", "pw") } });
    expect(still.statusCode).toBe(401);
  });

  it("can be checked one by one before they are named, and nothing is kept", async () => {
    const check = (payload: Record<string, unknown>) =>
      app.inject({ method: "POST", url: "/api/check-servers", payload, remoteAddress: `192.0.2.${ip++}` });
    const one = async (service: "imap" | "smtp", server: Record<string, unknown>) =>
      (await check({ username: "cat@own.example", password: "pw", [service]: [server] })).json()[service][0];
    expect(await one("imap", own.imap)).toBe("ok");
    expect(await one("imap", { host: "down.example.net", port: 993, security: "ssl" })).toBe("unreachable");
    expect(await one("imap", { host: "preauth.example", port: 143, security: "starttls" })).toBe("refused");
    expect(await one("imap", { host: "intranet.example", port: 993, security: "ssl" })).toBe("not_public");
    expect(await one("smtp", own.smtp)).toBe("ok");
    expect(await one("smtp", { host: "smtp.wrong.example", port: 465, security: "ssl" })).toBe("refused");
    // A password goes to one server per service.
    expect((await check({ username: "cat@own.example", password: "pw", imap: [own.imap, own.imap] })).statusCode).toBe(400);
    const wrong = await check({ username: "cat@own.example", password: "nope", imap: [own.imap] });
    expect(wrong.json()).toEqual({ imap: ["refused"] });
    expect((await check({ username: "cat@own.example", password: "pw", imap: [{ ...own.imap, port: 22 }] })).statusCode).toBe(400);
    expect((await check({ username: "cat@own.example", find: true, imap: Array(7).fill(own.imap) })).statusCode).toBe(400);
    expect((await check({ username: "a@posteo.de", password: "pw", imap: [own.imap] })).statusCode).toBe(409);
    // find: no password at all, only whether each server answers.
    imapOptions.length = 0;
    smtpOptions.length = 0;
    const find = await check({
      username: "cat@own.example",
      find: true,
      imap: [{ host: "imap.nothere.example", port: 993, security: "ssl" }, own.imap, { host: "intranet.example", port: 993, security: "ssl" }],
      smtp: [own.smtp, own.smtp],
    });
    expect(find.json()).toEqual({ imap: ["unreachable", "reachable", "unreachable"], smtp: ["reachable", "reachable"] });
    expect([imapOptions, smtpOptions]).toEqual([[], []]);
    expect((await check({ username: "cat@own.example", password: "pw", find: true, imap: [own.imap] })).statusCode).toBe(400);
    // Checked, not named: the address still has no mail server.
    const session = await app.inject({ method: "GET", url: "/jmap/session", headers: { authorization: basic("cat@own.example", "pw") } });
    expect([session.statusCode, session.json().reason]).toEqual([401, "no_mail_server"]);
  });

  it("once proved, serve that address with those credentials, over the checked addresses, also after a restart", async () => {
    imapOptions.length = 0;
    smtpOptions.length = 0;
    const res = await login({ username: "Ann@own.example", password: "pw", servers: own });
    expect(res.json()).toEqual(expect.objectContaining({ token: expect.any(String) }));
    expect(imapOptions[0]).toMatchObject({ host: "203.0.114.20", servername: "imap.own.example", port: 993, secure: true });
    expect(smtpOptions[0]).toMatchObject({ host: "203.0.114.21", servername: "smtp.own.example", port: 587, secure: false, requireTLS: true });
    const session = await app.inject({ method: "GET", url: "/jmap/session", headers: { authorization: basic("ann@own.example", "pw") } });
    expect(session.statusCode).toBe(200);
    // Another password for the address does not reach the named servers.
    imapOptions.length = 0;
    const other = await app.inject({ method: "GET", url: "/jmap/session", headers: { authorization: basic("ann@own.example", "guess") } });
    expect([other.statusCode, other.json().reason]).toEqual([401, "no_mail_server"]);
    expect(imapOptions).toEqual([]);
    // Servers named for the address with another password leave this binding as it was.
    const otherPw = await login({ username: "ann@own.example", password: "nope", servers: { ...own, imap: { host: "down.example.net", port: 993, security: "ssl" } } });
    expect(otherPw.statusCode).toBe(502);
    expect((await app.inject({ method: "GET", url: "/jmap/session", headers: { authorization: basic("ann@own.example", "pw") } })).statusCode).toBe(200);
    // Nor do other addresses of the domain.
    const neighbour = await app.inject({ method: "GET", url: "/jmap/session", headers: { authorization: basic("bob@own.example", "pw") } });
    expect(neighbour.statusCode).toBe(401);

    await app.close();
    await start();
    const again = await app.inject({ method: "GET", url: "/jmap/session", headers: { authorization: basic("ann@own.example", "pw") } });
    expect(again.statusCode).toBe(200);
  });
});

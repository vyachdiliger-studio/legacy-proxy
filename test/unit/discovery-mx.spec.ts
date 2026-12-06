// A domain's provider from its MX records (providers.json `mxDomains`), and
// discovery's `mx` source guessing names below the email domain, checked by a
// TLS handshake. DNS is replaced by recorders; the TLS probe meets local
// sockets only.

import net from "node:net";
import { describe, expect, it } from "vitest";
import {
  ProviderDiscovery,
  mxGuessOffer,
  probeTls,
  storedDiscoveredProvider,
  type DiscoveryDeps,
} from "../../src/auth/discovery.js";
import { MxLookup, orderMx, providerForMx, type MxRecord } from "../../src/auth/mx.js";
import { resolveLoginProvider, validateProviders } from "../../src/auth/providers.js";
import { parseDiscovery, type AppConfig, type ProviderConfig } from "../../src/util/config.js";

const PUBLIC = "203.0.114.10";

const entry = (host: string, extra: Partial<ProviderConfig> = {}): ProviderConfig => ({
  imap: { host: `imap.${host}`, port: 993, secure: true },
  smtp: { host: `smtp.${host}`, port: 465, secure: true },
  sieve: null,
  carddav: null,
  auth: { mech: ["PLAIN"] },
  ...extra,
});

describe("MX records", () => {
  it("are ordered by preference, as plain host names, without the null MX", () => {
    const records: MxRecord[] = [
      { exchange: "MX2.Beget.com.", priority: 20 },
      { exchange: "mx1.beget.com", priority: 10 },
      { exchange: ".", priority: 0 },
      { exchange: "mx1.beget.com", priority: 30 },
    ];
    expect(orderMx(records)).toEqual(["mx1.beget.com", "mx2.beget.com"]);
    const tie = [{ exchange: "b.example.net", priority: 5 }, { exchange: "a.example.net", priority: 5 }];
    expect(orderMx(tie)).toEqual(orderMx([...tie].reverse()));
  });

  it("are looked up once per domain while cached; a failed lookup gives none", async () => {
    const asked: string[] = [];
    const clock = { now: 0 };
    const mx = new MxLookup(
      {
        resolveMx: async (name) => {
          asked.push(name);
          if (name === "broken.example") throw Object.assign(new Error("ESERVFAIL"), { code: "ESERVFAIL" });
          return [{ exchange: "mx1.beget.com", priority: 10 }];
        },
        now: () => clock.now,
      },
      { successTtlMs: 1000, failureTtlMs: 100 },
    );
    expect(await Promise.all([mx.hosts("DVGames.ru"), mx.hosts("dvgames.ru")])).toEqual([["mx1.beget.com"], ["mx1.beget.com"]]);
    expect(await mx.hosts("broken.example")).toEqual([]);
    expect(await mx.hosts("not a domain")).toEqual([]);
    expect(asked).toEqual(["dvgames.ru", "broken.example"]);
    clock.now = 2000;
    await mx.hosts("dvgames.ru");
    expect(asked).toEqual(["dvgames.ru", "broken.example", "dvgames.ru"]);
  });

  it("pick the provider whose mxDomains take the most preferred exchanger", () => {
    const providers = {
      yandex: entry("yandex.ru", { domains: ["yandex.ru"], mxDomains: ["yandex.net"] }),
      beget: entry("beget.com", { mxDomains: ["Beget.com."] }),
    };
    expect(providerForMx(providers, ["mx1.beget.com"])).toBe("beget");
    expect(providerForMx(providers, ["mx.yandex.net", "mx1.beget.com"])).toBe("yandex");
    expect(providerForMx(providers, ["mx.notbeget.com", "beget.com.evil.org"])).toBeUndefined();
  });
});

describe("resolveLoginProvider with mxDomains", () => {
  const cfg = {
    defaultProvider: "none",
    providers: {
      posteo: entry("posteo.de", { domains: ["posteo.de"] }),
      beget: entry("beget.com", { domains: ["sgwed.ru"], mxDomains: ["beget.com"] }),
    },
    discovered: new Map(),
  } as unknown as AppConfig;
  const mxOf: Record<string, string[]> = { "dvgames.ru": ["mx1.beget.com"], "posteo.de": ["mx1.beget.com"] };
  const mxHosts = async (d: string) => mxOf[d] ?? [];

  it("serves a domain whose mail goes to the provider's exchangers, before discovery", async () => {
    let discovered = 0;
    const discover = async () => {
      discovered++;
      return null;
    };
    expect((await resolveLoginProvider(cfg, { username: "test@dvgames.ru" }, discover, mxHosts))?.name).toBe("beget");
    expect(discovered).toBe(0);
    expect((await resolveLoginProvider(cfg, { username: "a@posteo.de" }, discover, mxHosts))?.name).toBe("posteo");
    expect(await resolveLoginProvider(cfg, { username: "a@other.org" }, discover, mxHosts)).toBeNull();
    expect(discovered).toBe(1);
  });

  it("needs a list of domain names, and TLS to a public host", () => {
    expect(() => validateProviders({ x: entry("x.net", { mxDomains: ["hoster.net"] }) })).not.toThrow();
    for (const bad of [["net"], ["10.0.0.1"], ["a b.net"], "hoster.net", [3]]) {
      expect(() => validateProviders({ x: entry("x.net", { mxDomains: bad as unknown as string[] }) })).toThrow(/mxDomains/);
    }
    const plain = entry("x.net", { mxDomains: ["hoster.net"] });
    plain.imap = { host: "imap.x.net", port: 143, secure: false, allowPlaintext: true };
    expect(() => validateProviders({ x: plain })).toThrow(/must use TLS to a public host/);
    const local = entry("x.net", { mxDomains: ["hoster.net"] });
    local.smtp = { host: "127.0.0.1", port: 465, secure: true };
    expect(() => validateProviders({ x: local })).toThrow(/must use TLS to a public host/);
    expect(() => validateProviders({ x: null as unknown as ProviderConfig })).toThrow(/must be an object/);
  });
});

describe("discovery source mx", () => {
  it("is a DISCOVERY source, tried last", () => {
    expect(parseDiscovery("mx,autoconfig,srv")).toEqual(["autoconfig", "srv", "mx"]);
  });

  it("guesses below the email domain only, and only when it runs its own mail", () => {
    expect(mxGuessOffer("dvgames.ru", ["mx1.beget.com"]).imap).toEqual([]);
    expect(mxGuessOffer("github.io", ["mx.example.net"]).imap).toEqual([]);
    const offer = mxGuessOffer("dvgames.ru", ["mail.dvgames.ru"]);
    expect(offer.imap.map((c) => `${c.host}:${c.port}`)).toEqual(["imap.dvgames.ru:993", "mail.dvgames.ru:993"]);
    expect(offer.smtp.map((c) => `${c.host}:${c.port}`)).toEqual(["smtp.dvgames.ru:465", "mail.dvgames.ru:465"]);
    expect(offer.imap.every((c) => c.secure && !c.starttls)).toBe(true);
    expect(offer.probe).toBe(true);
  });

  function deps(tlsHosts: string[], addresses: Record<string, string[]> = {}) {
    const probed: string[] = [];
    const d: Partial<DiscoveryDeps> = {
      lookup: async (host) => (addresses[host] ?? [PUBLIC]).map((address) => ({ address, family: 4 })),
      resolveSrv: async () => {
        throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
      },
      fetchText: async () => {
        throw new Error("answered 404");
      },
      mxHosts: async (domain) => [`mx.${domain}`],
      probeTls: async (host, address, port) => {
        probed.push(`${host}@${address}:${port}`);
        if (!tlsHosts.includes(host)) throw new Error(`${host}: no TLS answer`);
      },
      now: () => 0,
    };
    return { d, probed };
  }

  it("takes the guessed servers that answer TLS with a valid certificate", async () => {
    const { d, probed } = deps(["mail.example.org", "smtp.example.org"]);
    const p = await new ProviderDiscovery({ sources: ["autoconfig", "srv", "mx"], allowedHosts: [] }, d).discover("example.org");
    expect(p).toEqual({
      imap: { host: "mail.example.org", port: 993, secure: true, starttls: false },
      smtp: { host: "smtp.example.org", port: 465, secure: true, starttls: false },
      sieve: null,
      carddav: null,
      auth: { mech: ["PLAIN", "LOGIN"] },
      discovered: { domain: "example.org", source: "mx" },
    });
    expect(probed).toContain(`imap.example.org@${PUBLIC}:993`);
  });

  it("finds nothing when no guess answers TLS, and never probes a private address", async () => {
    const none = deps([]);
    expect(await new ProviderDiscovery({ sources: ["mx"], allowedHosts: [] }, none.d).discover("example.org")).toBeNull();
    const priv = deps(["imap.example.org", "smtp.example.org"], { "imap.example.org": ["10.0.0.5"], "smtp.example.org": ["10.0.0.6"] });
    expect(await new ProviderDiscovery({ sources: ["mx"], allowedHosts: [] }, priv.d).discover("example.org")).toBeNull();
    expect(priv.probed.some((p) => p.startsWith("imap.example.org") || p.startsWith("smtp.example.org"))).toBe(false);
  });

  it("keeps to DISCOVERY_ALLOWED_HOSTS", async () => {
    const { d } = deps(["imap.example.org", "smtp.example.org"]);
    expect(await new ProviderDiscovery({ sources: ["mx"], allowedHosts: ["example.net"] }, d).discover("example.org")).toBeNull();
  });

  it("is kept like the other sources, and used only while mx is on", () => {
    const json = JSON.stringify({
      imap: { host: "imap.example.org", port: 993, secure: true, starttls: false },
      smtp: { host: "smtp.example.org", port: 465, secure: true, starttls: false },
      discovered: { domain: "example.org", source: "mx" },
    });
    expect(storedDiscoveredProvider("example.org", json, { sources: ["mx"], allowedHosts: [] })?.discovered?.source).toBe("mx");
    expect(storedDiscoveredProvider("example.org", json, { sources: ["autoconfig"], allowedHosts: [] })).toBeNull();
    expect(storedDiscoveredProvider("example.org", json.replace('"mx"', '"guess"'), { sources: ["mx"], allowedHosts: [] })).toBeNull();
    const elsewhere = json.replaceAll("example.org", "beget.com").replace('"domain":"beget.com"', '"domain":"example.org"');
    expect(storedDiscoveredProvider("example.org", elsewhere, { sources: ["mx"], allowedHosts: [] })).toBeNull();
    const idn = json.replaceAll("example.org", "xn--e1afmkfd.org").replace('"domain":"xn--e1afmkfd.org"', '"domain":"пример.org"');
    expect(storedDiscoveredProvider("пример.org", idn, { sources: ["mx"], allowedHosts: [] })).not.toBeNull();
  });

  it("waits for a slower source until the time is up when mx finds nothing", async () => {
    const { d } = deps([]);
    d.fetchText = async () => {
      await new Promise((resolve) => setTimeout(resolve, 900));
      return `<clientConfig><emailProvider id="x"><incomingServer type="imap"><hostname>imap.example.org</hostname><port>993</port><socketType>SSL</socketType></incomingServer><outgoingServer type="smtp"><hostname>smtp.example.org</hostname><port>465</port><socketType>SSL</socketType></outgoingServer></emailProvider></clientConfig>`;
    };
    const p = await new ProviderDiscovery({ sources: ["autoconfig", "mx"], allowedHosts: [] }, d, { totalTimeoutMs: 1500 }).discover("example.org");
    expect(p?.discovered?.source).toBe("autoconfig");
  });

  it("after the threshold takes a source's answer while mx is still running", async () => {
    const { d } = deps(["imap.example.org", "smtp.example.org"]);
    d.mxHosts = () => new Promise(() => {});
    d.fetchText = async () => {
      await new Promise((resolve) => setTimeout(resolve, 900));
      return `<clientConfig><emailProvider id="x"><incomingServer type="imap"><hostname>imap.example.org</hostname><port>993</port><socketType>SSL</socketType></incomingServer><outgoingServer type="smtp"><hostname>smtp.example.org</hostname><port>465</port><socketType>SSL</socketType></outgoingServer></emailProvider></clientConfig>`;
    };
    const p = await new ProviderDiscovery({ sources: ["autoconfig", "mx"], allowedHosts: [] }, d, { totalTimeoutMs: 1200 }).discover("example.org");
    expect(p?.discovered?.source).toBe("autoconfig");
  });

  it("takes the mx answer when a slower source would use up the time", async () => {
    const { d } = deps(["imap.example.org", "smtp.example.org"]);
    d.fetchText = () => new Promise(() => {});
    const started = Date.now();
    const p = await new ProviderDiscovery({ sources: ["autoconfig", "mx"], allowedHosts: [] }, d, { totalTimeoutMs: 1500 }).discover("example.org");
    expect(p?.discovered?.source).toBe("mx");
    expect(Date.now() - started).toBeLessThan(1500);
  });

  async function peer(onConnection: (s: net.Socket) => void): Promise<{ port: number; close: () => Promise<void> }> {
    const sockets: net.Socket[] = [];
    const server = net.createServer((s) => {
      sockets.push(s);
      onConnection(s);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    return {
      port: (server.address() as net.AddressInfo).port,
      close: () => {
        sockets.forEach((s) => s.destroy());
        return new Promise((resolve) => server.close(() => resolve()));
      },
    };
  }

  it("probe: a peer that says nothing is given up at the deadline", async () => {
    const quiet = await peer(() => {});
    const started = Date.now();
    await expect(probeTls("imap.example.org", "127.0.0.1", quiet.port, 300)).rejects.toThrow(/no TLS answer/);
    expect(Date.now() - started).toBeLessThan(2000);
    await quiet.close();
  });

  it("probe: a peer that is not TLS is refused", async () => {
    const plain = await peer((s) => s.end("* OK IMAP ready\r\n"));
    await expect(probeTls("imap.example.org", "127.0.0.1", plain.port, 2000)).rejects.toThrow(/imap\.example\.org/);
    await plain.close();
  });
});

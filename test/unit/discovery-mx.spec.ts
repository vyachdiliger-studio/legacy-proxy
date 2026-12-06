// A domain's provider from its MX records: providers.json `mxDomains`, and
// discovery's `mx` source guessing host names checked by a TLS handshake.
// DNS and TLS are replaced by recorders: nothing here reaches the network.

import { describe, expect, it } from "vitest";
import {
  ProviderDiscovery,
  guessBases,
  mxGuessOffer,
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

  it("needs a list of domain names", () => {
    expect(() => validateProviders({ x: entry("x.net", { mxDomains: ["hoster.net"] }) })).not.toThrow();
    for (const bad of [["net"], ["10.0.0.1x y"], "hoster.net", [3]]) {
      expect(() => validateProviders({ x: entry("x.net", { mxDomains: bad as unknown as string[] }) })).toThrow(/mxDomains/);
    }
  });
});

describe("discovery source mx", () => {
  it("is a DISCOVERY source, tried last", () => {
    expect(parseDiscovery("mx,autoconfig,srv")).toEqual(["autoconfig", "srv", "mx"]);
  });

  it("guesses below a mail exchanger's domain only when its name says it is one", () => {
    expect(guessBases("dvgames.ru", ["mx1.beget.com", "mx2.beget.com"])).toEqual(["beget.com", "dvgames.ru"]);
    expect(guessBases("example.co.uk", ["example.co.uk", "mail.example.co.uk"])).toEqual(["example.co.uk"]);
    expect(guessBases("shop.example", ["server7.hosting.example"])).toEqual(["shop.example"]);
    expect(guessBases("a.org", ["mx.co"])).toEqual(["a.org"]);
    const offer = mxGuessOffer("dvgames.ru", ["mx1.beget.com"]);
    expect(offer.imap.map((c) => `${c.host}:${c.port}`)).toEqual(["imap.beget.com:993", "mail.beget.com:993", "imap.dvgames.ru:993", "mail.dvgames.ru:993"]);
    expect(offer.smtp.map((c) => `${c.host}:${c.port}`)).toEqual(["smtp.beget.com:465", "mail.beget.com:465", "smtp.dvgames.ru:465", "mail.dvgames.ru:465"]);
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
      mxHosts: async () => ["mx1.beget.com", "mx2.beget.com"],
      probeTls: async (host, address, port) => {
        probed.push(`${host}@${address}:${port}`);
        if (!tlsHosts.includes(host)) throw new Error(`${host}: no TLS answer`);
      },
      now: () => 0,
    };
    return { d, probed };
  }

  it("takes the guessed servers that answer TLS with a valid certificate", async () => {
    const { d, probed } = deps(["imap.beget.com", "smtp.beget.com", "mail.dvgames.ru"]);
    const p = await new ProviderDiscovery({ sources: ["autoconfig", "srv", "mx"], allowedHosts: [] }, d).discover("dvgames.ru");
    expect(p).toEqual({
      imap: { host: "imap.beget.com", port: 993, secure: true, starttls: false },
      smtp: { host: "smtp.beget.com", port: 465, secure: true, starttls: false },
      sieve: null,
      carddav: null,
      auth: { mech: ["PLAIN", "LOGIN"] },
      discovered: { domain: "dvgames.ru", source: "mx" },
    });
    expect(probed).toContain(`imap.beget.com@${PUBLIC}:993`);
  });

  it("finds nothing when no guess answers TLS, and never probes a private address", async () => {
    const none = deps([]);
    expect(await new ProviderDiscovery({ sources: ["mx"], allowedHosts: [] }, none.d).discover("dvgames.ru")).toBeNull();
    const priv = deps(["imap.beget.com", "smtp.beget.com"], { "imap.beget.com": ["10.0.0.5"], "smtp.beget.com": ["10.0.0.6"] });
    expect(await new ProviderDiscovery({ sources: ["mx"], allowedHosts: [] }, priv.d).discover("dvgames.ru")).toBeNull();
    expect(priv.probed.some((p) => p.startsWith("imap.beget.com") || p.startsWith("smtp.beget.com"))).toBe(false);
  });

  it("keeps to DISCOVERY_ALLOWED_HOSTS", async () => {
    const { d } = deps(["imap.beget.com", "smtp.beget.com"]);
    expect(await new ProviderDiscovery({ sources: ["mx"], allowedHosts: ["example.net"] }, d).discover("dvgames.ru")).toBeNull();
  });

  it("is kept like the other sources", () => {
    const json = JSON.stringify({
      imap: { host: "imap.beget.com", port: 993, secure: true, starttls: false },
      smtp: { host: "smtp.beget.com", port: 465, secure: true, starttls: false },
      discovered: { domain: "dvgames.ru", source: "mx" },
    });
    expect(storedDiscoveredProvider("dvgames.ru", json, { sources: ["mx"], allowedHosts: [] })?.discovered?.source).toBe("mx");
    expect(storedDiscoveredProvider("dvgames.ru", json.replace('"mx"', '"guess"'), { sources: ["mx"], allowedHosts: [] })).toBeNull();
  });
});

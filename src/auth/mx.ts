// MX records of email domains, for providers.json `mxDomains`: a provider
// serves every email domain whose mail exchangers are under one of its
// domains (a hoster's customers on their own domains: `mxDomains:
// ["hoster.net"]` takes every domain with MX `mx1.hoster.net`), without
// listing each domain. The operator names the hoster; nothing is guessed.
//
// Answers are cached per domain, and lookups for one domain running at the
// same time share one query. A domain without MX records, or one whose lookup
// fails, has none.
import dns from "node:dns/promises";
import { domainToASCII } from "node:url";
import { plainHostName, type ProviderConfig } from "../util/config.js";

export interface MxRecord {
  exchange: string;
  priority: number;
}

export interface MxOptions {
  successTtlMs: number;
  failureTtlMs: number;
  maxEntries: number;
  timeoutMs: number;
}

export const MX_DEFAULTS: MxOptions = {
  successTtlMs: 60 * 60_000,
  failureTtlMs: 5 * 60_000,
  maxEntries: 1_000,
  timeoutMs: 3_000,
};

/**
 * The exchanges of `records`, lowest preference value first and by name
 * within one preference (DNS answers come in any order), as plain host names;
 * the null MX (".") is left out.
 */
export function orderMx(records: MxRecord[]): string[] {
  const hosts = [...records]
    .sort((a, b) => a.priority - b.priority || a.exchange.toLowerCase().localeCompare(b.exchange.toLowerCase()))
    .map((r) => plainHostName(r.exchange))
    .filter((h): h is string => h !== null);
  return [...new Set(hosts)];
}

/** `domain` lower-cased, in ASCII form and without a trailing dot, or null when it is not a plain host name. */
export function mxDomain(domain: string): string | null {
  const ascii = domainToASCII(domain.trim().toLowerCase());
  return ascii ? plainHostName(ascii) : null;
}

/** True when `host` is `suffix` or a name below it. */
export function underDomain(host: string, suffix: string): boolean {
  return host === suffix || host.endsWith(`.${suffix}`);
}

/**
 * The provider whose `mxDomains` take the first of `hosts` (lowest preference
 * first) any provider takes, or undefined. Providers are tried in the order of
 * providers.json.
 */
export function providerForMx(providers: Record<string, ProviderConfig>, hosts: string[]): string | undefined {
  for (const host of hosts) {
    for (const [name, p] of Object.entries(providers)) {
      if (p?.mxDomains?.some((d) => { const m = mxDomain(d); return m !== null && underDomain(host, m); })) return name;
    }
  }
  return undefined;
}

export class MxLookup {
  private readonly opts: MxOptions;
  private readonly resolveMx: (name: string) => Promise<MxRecord[]>;
  private readonly now: () => number;
  private readonly cache = new Map<string, { hosts: string[]; expires: number }>();
  private readonly running = new Map<string, Promise<string[]>>();

  constructor(
    deps: { resolveMx?: (name: string) => Promise<MxRecord[]>; now?: () => number } = {},
    opts: Partial<MxOptions> = {},
  ) {
    this.opts = { ...MX_DEFAULTS, ...opts };
    const resolver = new dns.Resolver({ timeout: this.opts.timeoutMs, tries: 1 });
    this.resolveMx = deps.resolveMx ?? ((name) => resolver.resolveMx(name));
    this.now = deps.now ?? Date.now;
  }

  /** The mail exchangers of `domain`, lowest preference value first; none when it has none or the lookup failed. */
  async hosts(domain: string): Promise<string[]> {
    const key = mxDomain(domain);
    if (!key) return [];
    const hit = this.cache.get(key);
    if (hit && hit.expires > this.now()) return [...hit.hosts];
    if (hit) this.cache.delete(key);
    let running = this.running.get(key);
    if (!running) {
      running = this.query(key)
        .then((hosts) => {
          this.remember(key, hosts);
          return hosts;
        })
        .finally(() => this.running.delete(key));
      this.running.set(key, running);
    }
    return [...(await running)];
  }

  private async query(name: string): Promise<string[]> {
    let timer: NodeJS.Timeout | undefined;
    try {
      const records = await Promise.race([
        this.resolveMx(name),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error("timed out")), this.opts.timeoutMs);
        }),
      ]);
      return orderMx(records);
    } catch {
      return [];
    } finally {
      clearTimeout(timer);
    }
  }

  private remember(key: string, hosts: string[]): void {
    this.cache.delete(key);
    this.cache.set(key, { hosts, expires: this.now() + (hosts.length ? this.opts.successTtlMs : this.opts.failureTtlMs) });
    for (const oldest of this.cache.keys()) {
      if (this.cache.size <= this.opts.maxEntries) break;
      this.cache.delete(oldest);
    }
  }
}

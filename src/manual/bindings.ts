// Which servers a user named by hand (manual/servers.ts) serve an address:
// one binding per address and password, kept in the database. A login with
// that password goes to them before any provider; another password of the
// address is not bound by it.
import { credentialTag } from "../auth/session.js";
import { hostAllowed } from "../auth/discovery.js";
import type { LoginProvider } from "../auth/providers.js";
import type { Store } from "../state/store.js";
import type { AppConfig, ProviderConfig } from "../util/config.js";
import { log } from "../util/log.js";
import { storedManualProvider } from "./servers.js";

export class ManualBindings {
  constructor(
    private readonly cfg: AppConfig,
    private readonly store: Store,
  ) {}

  /** The address bindings are kept under: the user name, its case aside. */
  static address(username: string): string {
    return username.trim().toLowerCase();
  }

  /** The tag a binding holds: the address and password, never the password itself. */
  private tag(username: string, password: string): string {
    return credentialTag(this.cfg.vaultKey, { mech: "PLAIN", username: ManualBindings.address(username), password });
  }

  /**
   * Load the servers earlier logins kept, checked against today's rules
   * (DISCOVERY_ALLOWED_HOSTS). Those that no longer pass are not loaded: their
   * accounts fail rather than reach anything else.
   */
  load(): void {
    const allowed = this.cfg.discovery?.allowedHosts ?? [];
    for (const row of this.store.manualProviders()) {
      const p = storedManualProvider(row.name, row.config);
      if (p && hostAllowed(p.imap.host, allowed) && hostAllowed(p.smtp.host, allowed)) this.cfg.manual?.set(row.name, p);
      else log.warn({ provider: row.name }, "kept hand-named servers no longer pass the checks; not used");
    }
  }

  /**
   * The servers bound to `username` with this password; "blocked" when they
   * are bound but today's settings refuse them (the password then goes
   * nowhere); null when there is no binding.
   */
  find(username: string, password: string): LoginProvider | "blocked" | null {
    const name = this.store.manualLogin(ManualBindings.address(username), this.tag(username, password));
    if (!name) return null;
    const provider = this.cfg.manual?.get(name);
    return provider ? { name, provider: structuredClone(provider) } : "blocked";
  }

  /** Bind `username` with this password to the servers `name`, which a login just proved. */
  keep(username: string, password: string, name: string, provider: ProviderConfig): void {
    this.store.saveManualLogin(ManualBindings.address(username), this.tag(username, password), name, JSON.stringify(provider));
    this.cfg.manual?.set(name, provider);
  }
}

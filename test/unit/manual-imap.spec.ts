// The login at an IMAP server a user named (openImap with timeoutMs) with the
// real imapflow against a scripted server on 127.0.0.1: a refused password is
// refused, and a PREAUTH greeting, which opens a session without the password
// ever being checked, is not taken for a login.

import { afterEach, describe, expect, it } from "vitest";
import { openImap } from "../../src/imap/client.js";
import type { ProviderConfig } from "../../src/util/config.js";
import { startScriptedImap, type ScriptedImap } from "./scripted-imap.js";

let imap: ScriptedImap | undefined;
afterEach(async () => {
  await imap?.close();
  imap = undefined;
});

const provider = (port: number): ProviderConfig => ({
  imap: { host: "127.0.0.1", port, secure: false },
  smtp: { host: "127.0.0.1", port: 1, secure: false },
  sieve: null,
  carddav: null,
  auth: { mech: ["PLAIN"] },
});
const open = (password: string) =>
  openImap({ provider: provider(imap!.port), creds: { mech: "PLAIN", username: "ann@example.org", password }, timeoutMs: 3_000 });

describe("a login at a named IMAP server", () => {
  it("logs in with the password", async () => {
    imap = await startScriptedImap((_user, pass) => (pass === "pw" ? "ok" : "no"));
    const client = await open("pw");
    client.close();
    expect(imap.attempts.map((a) => a.answer)).toEqual(["ok"]);
  });

  it("refuses a wrong password", async () => {
    imap = await startScriptedImap(() => "no");
    await expect(open("nope")).rejects.toMatchObject({ authenticationFailed: true });
  });

  it("refuses a PREAUTH greeting: nobody logged in with the password", async () => {
    imap = await startScriptedImap(() => "ok", { preauth: true });
    await expect(open("anything")).rejects.toMatchObject({ preauth: true });
    expect(imap.attempts).toEqual([]);
  });
});

// Whether a mail server answers at all, asked without any credential
// (manual/probe.ts answers).
import net from "node:net";
import { probeTls } from "../auth/discovery.js";

const REACH_TIMEOUT_MS = 5_000;

/**
 * True when `host` answers at `address`: a TLS handshake with a certificate
 * valid for `host` when `tls`, else a TCP connection (a STARTTLS upgrade
 * needs the mail protocol).
 */
export async function reachable(host: string, address: string, port: number, tls: boolean): Promise<boolean> {
  if (tls) {
    try {
      await probeTls(host, address, port, REACH_TIMEOUT_MS);
      return true;
    } catch {
      return false;
    }
  }
  return new Promise<boolean>((resolve) => {
    const socket = net.connect({ host: address, port });
    const done = (ok: boolean) => {
      clearTimeout(timer);
      socket.destroy();
      resolve(ok);
    };
    const timer = setTimeout(() => done(false), REACH_TIMEOUT_MS);
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
  });
}

// Whether a mail server answers at all, without any credential: before a
// password is sent to a server a user may only have guessed (auth/manual.ts).
import net from "node:net";
import { probeTls } from "./discovery.js";

/**
 * True when `host` at the checked `address` answers on `port`: a TLS
 * handshake with a certificate valid for `host` for implicit TLS, a TCP
 * connection for STARTTLS (whose upgrade needs the mail protocol).
 */
export async function reachable(host: string, address: string, port: number, security: "ssl" | "starttls", timeoutMs = 5_000): Promise<boolean> {
  if (security === "ssl") {
    try {
      await probeTls(host, address, port, timeoutMs);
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
    const timer = setTimeout(() => done(false), timeoutMs);
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
  });
}

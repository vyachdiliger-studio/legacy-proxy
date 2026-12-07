import nodemailer from "nodemailer";
import SMTPConnection from "nodemailer/lib/smtp-connection/index.js";
import type { Credentials } from "../auth/credentials.js";
import { connectHost } from "../auth/discovery.js";
import { assertTransport, loginName, transportOf } from "../auth/providers.js";
import type { ProviderConfig } from "../util/config.js";

export interface SubmitResult {
  messageId: string;
  envelope: { from: string; to: string[] };
  accepted: string[];
  rejected: string[];
  response: string;
}

/** A transport to `provider`'s submission server, logged in as `creds`. */
async function smtpTransport(provider: ProviderConfig, creds: Credentials) {
  // A plain connection is used only where the provider entry allows it; with
  // `starttls` nodemailer refuses to authenticate unless the upgrade happened.
  assertTransport("smtp", provider.smtp);
  const { secure, starttls } = transportOf("smtp", provider.smtp);
  const target = await connectHost(provider, provider.smtp);
  const user = loginName(provider.smtp, creds.username);
  return nodemailer.createTransport({
    host: target.host,
    ...(target.servername ? { servername: target.servername } : {}),
    port: provider.smtp.port,
    secure,
    requireTLS: starttls,
    // Servers a user named log in on every submission, advertised or not.
    ...(provider.manual ? { forceAuth: true } : {}),
    auth: creds.mech === "XOAUTH2" && creds.accessToken
      ? { type: "OAuth2", user, accessToken: creds.accessToken }
      : { user, pass: creds.password ?? "" },
  });
}

/**
 * Connect and log in at `provider`'s submission server, sending nothing. An
 * AUTH command is always sent, so a server that offers none refuses (EAUTH)
 * instead of passing unchecked. Every phase has `timeoutMs`; the socket is
 * destroyed in the end whatever happened.
 */
export async function verifySmtp(provider: ProviderConfig, creds: Credentials, timeoutMs = 15_000): Promise<void> {
  assertTransport("smtp", provider.smtp);
  const { secure, starttls } = transportOf("smtp", provider.smtp);
  const target = await connectHost(provider, provider.smtp);
  const conn = new SMTPConnection({
    host: target.host,
    ...(target.servername ? { servername: target.servername } : {}),
    port: provider.smtp.port,
    secure,
    requireTLS: starttls,
    connectionTimeout: timeoutMs,
    greetingTimeout: timeoutMs,
    socketTimeout: timeoutMs,
  });
  let deadline: NodeJS.Timeout | undefined;
  try {
    // One outcome: the login, an error at any point, or the deadline.
    await new Promise<void>((resolve, reject) => {
      deadline = setTimeout(() => reject(Object.assign(new Error("SMTP check timed out"), { code: "ETIMEDOUT" })), timeoutMs * 2);
      conn.on("error", reject);
      conn.connect(() => {
        conn.login({ user: loginName(provider.smtp, creds.username), pass: creds.password ?? "" }, (err) => {
          if (err) reject(err);
          else if (!conn.authenticated) reject(Object.assign(new Error("SMTP server did not authenticate"), { code: "EAUTH" }));
          else resolve();
        });
      });
    });
  } finally {
    clearTimeout(deadline);
    conn.close();
    // close() only half-closes a connected socket: a peer that keeps its side open must not hold it.
    (conn as unknown as { _socket?: { destroy(): void } })._socket?.destroy();
  }
}

export async function submit(opts: {
  provider: ProviderConfig;
  creds: Credentials;
  envelopeFrom: string;
  rcptTo: string[];
  raw: Buffer;
}): Promise<SubmitResult> {
  const { provider, creds, envelopeFrom, rcptTo, raw } = opts;
  const transport = await smtpTransport(provider, creds);

  const info = await transport.sendMail({
    raw,
    envelope: { from: envelopeFrom, to: rcptTo },
  });

  return {
    messageId: info.messageId,
    envelope: { from: envelopeFrom, to: rcptTo },
    accepted: info.accepted as string[],
    rejected: info.rejected as string[],
    response: info.response,
  };
}

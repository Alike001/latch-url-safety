// Protective DNS: two resolvers run by different organisations that refuse to resolve domains their threat feeds
// list (Cloudflare 1.1.1.2, malware only; Quad9 9.9.9.9), compared with an unfiltered resolver (Google 8.8.8.8).
// A domain that resolves normally but is refused by a protective resolver is listed by that resolver's feeds.
import { randomInt } from "node:crypto";
import { connect } from "node:http2";

import { decodeResponse, encodeQuery, TYPES } from "./dnswire.js";
import { getJson } from "./net.js";

export interface ResolverAnswer {
  resolver: string;
  /** NOERROR, NXDOMAIN, SERVFAIL ... */
  status: string;
  addresses: string[];
  blocked: boolean;
  note?: string;
}

interface JsonDns {
  Status: number;
  Answer?: { type: number; data: string }[];
  Comment?: string[] | string;
}

const STATUS = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"];

/** Unfiltered resolution, the baseline. */
export async function baseline(domain: string): Promise<ResolverAnswer> {
  const r = await getJson<JsonDns>(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`, "application/dns-json", 6000);
  return {
    resolver: "Google Public DNS, unfiltered",
    status: STATUS[r.Status] ?? `RCODE${r.Status}`,
    addresses: (r.Answer ?? []).filter((a) => a.type === 1).map((a) => a.data),
    blocked: false,
  };
}

/** Cloudflare's malware-blocking resolver answers 0.0.0.0, with Extended DNS Error 16 (Censored), for listed domains. */
export function readCloudflare(r: JsonDns): ResolverAnswer {
  const addresses = (r.Answer ?? []).filter((a) => a.type === 1).map((a) => a.data);
  const comment = ([] as string[]).concat(r.Comment ?? []).join(" ");
  const blocked = addresses.includes("0.0.0.0") || /EDE\((15|16|17)\)|Censored|Blocked|Filtered/i.test(comment);
  return {
    resolver: "Cloudflare's malware-blocking resolver 1.1.1.2",
    status: STATUS[r.Status] ?? `RCODE${r.Status}`,
    addresses,
    blocked,
    ...(comment ? { note: comment } : {}),
  };
}

export async function cloudflare(domain: string): Promise<ResolverAnswer> {
  return readCloudflare(await getJson<JsonDns>(`https://security.cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=A`, "application/dns-json", 6000));
}

/** GET over HTTP/2: Quad9's DoH endpoint refuses HTTP/1.1 (505), which is all fetch speaks. */
function h2get(origin: string, path: string, accept: string, timeoutMs: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const session = connect(origin);
    const timer = setTimeout(() => {
      session.destroy();
      reject(new Error(`${new URL(origin).host}: TimeoutError`));
    }, timeoutMs);
    const fail = (error: Error) => {
      clearTimeout(timer);
      session.destroy();
      reject(new Error(`${new URL(origin).host}: ${error.message}`));
    };
    session.on("error", fail);
    const req = session.request({ ":method": "GET", ":path": path, accept, "user-agent": "latch-url-safety/1.0" });
    const chunks: Buffer[] = [];
    let status = 0;
    req.on("response", (headers) => (status = Number(headers[":status"])));
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("error", fail);
    req.on("end", () => {
      clearTimeout(timer);
      session.close();
      if (status !== 200) return reject(new Error(`${new URL(origin).host}: HTTP ${status}`));
      resolve(Buffer.concat(chunks));
    });
    req.end();
  });
}

/** Quad9 answers NXDOMAIN for listed domains; that is a block only when the unfiltered resolver finds the name. */
export async function quad9(domain: string): Promise<{ status: string; addresses: string[] }> {
  const id = randomInt(0, 0xffff);
  const wire = encodeQuery(id, domain, TYPES.A, true).toString("base64url");
  const body = await h2get("https://dns.quad9.net", `/dns-query?dns=${wire}`, "application/dns-message", 6000);
  const decoded = decodeResponse(body, id);
  return { status: decoded.rcodeName, addresses: decoded.answers.filter((a) => a.type === "A").map((a) => a.data) };
}

export interface DomainCheck {
  baseline: ResolverAnswer;
  resolvers: ResolverAnswer[];
  errors: string[];
}

export async function checkDomain(domain: string): Promise<DomainCheck> {
  const [base, cf, q9] = await Promise.allSettled([baseline(domain), cloudflare(domain), quad9(domain)]);
  if (base.status === "rejected") throw new Error(`Unfiltered DNS lookup failed: ${(base.reason as Error).message}`);
  const errors: string[] = [];
  const resolvers: ResolverAnswer[] = [];
  if (cf.status === "fulfilled") resolvers.push(cf.value);
  else errors.push(`Cloudflare 1.1.1.2: ${(cf.reason as Error).message}`);
  if (q9.status === "fulfilled") {
    const resolves = base.value.status === "NOERROR" && base.value.addresses.length > 0;
    resolvers.push({
      resolver: "Quad9's threat-blocking resolver 9.9.9.9",
      status: q9.value.status,
      addresses: q9.value.addresses,
      blocked: resolves && q9.value.status === "NXDOMAIN",
    });
  } else errors.push(`Quad9: ${(q9.reason as Error).message}`);
  return { baseline: base.value, resolvers, errors };
}

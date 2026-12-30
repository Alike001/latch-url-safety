// Minimal DNS wire format (RFC 1035, EDNS0 per RFC 6891), for DNS-over-HTTPS queries (RFC 8484).
// Taken from latch-dns-authoritative, without its UDP and TCP transports.

export const TYPES: Record<string, number> = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, DS: 43, DNSKEY: 48, CAA: 257,
};
const TYPE_NAMES = Object.fromEntries(Object.entries(TYPES).map(([k, v]) => [v, k]));
export const RCODES = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"];

export interface DnsRecord {
  name: string;
  type: string;
  ttl: number;
  data: string;
}

export interface DnsResponse {
  rcode: number;
  rcodeName: string;
  authoritative: boolean;
  truncated: boolean;
  answers: DnsRecord[];
  authority: DnsRecord[];
  additional: DnsRecord[];
}

export function typeName(type: number): string {
  return TYPE_NAMES[type] ?? `TYPE${type}`;
}

function encodeName(name: string): Buffer {
  const parts = name.replace(/\.$/, "").split(".").filter(Boolean);
  const bytes: number[] = [];
  for (const label of parts) {
    const raw = Buffer.from(label, "ascii");
    if (raw.length > 63) throw new Error(`label too long: ${label}`);
    bytes.push(raw.length, ...raw);
  }
  bytes.push(0);
  return Buffer.from(bytes);
}

export function encodeQuery(id: number, name: string, type: number, recursionDesired: boolean): Buffer {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(recursionDesired ? 0x0100 : 0x0000, 2);
  header.writeUInt16BE(1, 4); // QDCOUNT
  header.writeUInt16BE(1, 10); // ARCOUNT: the EDNS0 OPT record
  const question = Buffer.alloc(4);
  question.writeUInt16BE(type, 0);
  question.writeUInt16BE(1, 2); // class IN
  // OPT: root name, type 41, UDP payload 1232, no extended flags, no options.
  const opt = Buffer.from([0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
  return Buffer.concat([header, encodeName(name), question, opt]);
}

function readName(buf: Buffer, start: number): [string, number] {
  const labels: string[] = [];
  let offset = start;
  let end = -1;
  for (let jumps = 0; jumps < 64; jumps++) {
    if (offset >= buf.length) throw new Error("name runs past the message");
    const len = buf[offset];
    if (len === 0) {
      if (end < 0) end = offset + 1;
      return [labels.join(".").toLowerCase(), end];
    }
    if ((len & 0xc0) === 0xc0) {
      if (end < 0) end = offset + 2;
      offset = ((len & 0x3f) << 8) | buf[offset + 1];
      continue;
    }
    labels.push(buf.subarray(offset + 1, offset + 1 + len).toString("latin1"));
    offset += 1 + len;
  }
  throw new Error("name compression loop");
}

function readData(buf: Buffer, type: number, start: number, length: number): string {
  const rdata = buf.subarray(start, start + length);
  switch (type) {
    case TYPES.A:
      return [...rdata].join(".");
    case TYPES.AAAA: {
      const groups: string[] = [];
      for (let i = 0; i < 16; i += 2) groups.push(rdata.readUInt16BE(i).toString(16));
      return groups.join(":").replace(/\b:?(?:0+:){2,}/, "::");
    }
    case TYPES.NS:
    case TYPES.CNAME:
    case TYPES.PTR:
      return readName(buf, start)[0] || ".";
    case TYPES.MX:
      // "0 ." is a null MX (RFC 7505): the domain accepts no mail.
      return `${rdata.readUInt16BE(0)} ${readName(buf, start + 2)[0] || "."}`;
    case TYPES.SRV:
      return `${rdata.readUInt16BE(0)} ${rdata.readUInt16BE(2)} ${rdata.readUInt16BE(4)} ${readName(buf, start + 6)[0]}`;
    case TYPES.TXT: {
      const strings: string[] = [];
      for (let i = 0; i < rdata.length; ) {
        const len = rdata[i];
        strings.push(rdata.subarray(i + 1, i + 1 + len).toString("utf8"));
        i += 1 + len;
      }
      return strings.join("");
    }
    case TYPES.SOA: {
      const [mname, next] = readName(buf, start);
      const [rname, after] = readName(buf, next);
      return `${mname} ${rname} ${buf.readUInt32BE(after)}`;
    }
    case TYPES.DS:
      return `${rdata.readUInt16BE(0)} ${rdata[2]} ${rdata[3]} ${rdata.subarray(4).toString("hex").toUpperCase()}`;
    case TYPES.CAA: {
      const tagLength = rdata[1];
      return `${rdata[0]} ${rdata.subarray(2, 2 + tagLength).toString("ascii")} "${rdata.subarray(2 + tagLength).toString("utf8")}"`;
    }
    default:
      return rdata.toString("hex");
  }
}

export function decodeResponse(buf: Buffer, expectedId: number): DnsResponse {
  if (buf.length < 12) throw new Error("response shorter than a DNS header");
  if (buf.readUInt16BE(0) !== expectedId) throw new Error("response id does not match the query");
  const flags = buf.readUInt16BE(2);
  if (!(flags & 0x8000)) throw new Error("message is not a response");
  const counts = [4, 6, 8, 10].map((o) => buf.readUInt16BE(o));
  let offset = 12;
  for (let q = 0; q < counts[0]; q++) offset = readName(buf, offset)[1] + 4;
  const sections: DnsRecord[][] = [[], [], []];
  for (let s = 0; s < 3; s++) {
    for (let r = 0; r < counts[s + 1]; r++) {
      const [name, next] = readName(buf, offset);
      const type = buf.readUInt16BE(next);
      const ttl = buf.readUInt32BE(next + 4);
      const length = buf.readUInt16BE(next + 8);
      const dataStart = next + 10;
      if (dataStart + length > buf.length) throw new Error("record runs past the message");
      if (type !== 41) sections[s].push({ name, type: typeName(type), ttl, data: readData(buf, type, dataStart, length) });
      offset = dataStart + length;
    }
  }
  const rcode = flags & 0x000f;
  return {
    rcode,
    rcodeName: RCODES[rcode] ?? `RCODE${rcode}`,
    authoritative: Boolean(flags & 0x0400),
    truncated: Boolean(flags & 0x0200),
    answers: sections[0],
    authority: sections[1],
    additional: sections[2],
  };
}


import { bytesEqual, bytesToHex } from "./crypto";

/**
 * A strict reader for the DER this intake meets: the X.509 certificates of an App Attest chain and ECDSA signatures.
 * Anything outside that subset throws, and callers treat a throw as a refusal.
 */
export type Node = { tag: number; value: Uint8Array; raw: Uint8Array };

function read(bytes: Uint8Array): { node: Node; rest: Uint8Array } {
  const tag = bytes[0];
  const first = bytes[1];
  if (tag === undefined || first === undefined || (tag & 0x1f) === 0x1f) throw new Error("der");
  let header = 2;
  let length = first;
  if (first >= 0x80) {
    const count = first & 0x7f;
    // Indefinite lengths are not DER, and nothing here is 4 GiB long.
    if (count < 1 || count > 4 || bytes.length < 2 + count) throw new Error("der");
    length = 0;
    for (let index = 0; index < count; index += 1) length = length * 256 + bytes[2 + index]!;
    if (bytes[2] === 0 || length < 0x80) throw new Error("der");
    header += count;
  }
  if (bytes.length < header + length) throw new Error("der");
  return {
    node: {
      tag,
      value: bytes.subarray(header, header + length),
      raw: bytes.subarray(0, header + length),
    },
    rest: bytes.subarray(header + length),
  };
}

/** The single element `bytes` holds, with nothing after it. */
export function parse(bytes: Uint8Array, tag?: number): Node {
  const { node, rest } = read(bytes);
  if (rest.length > 0 || (tag !== undefined && node.tag !== tag)) throw new Error("der");
  return node;
}

export function children(node: Node): Node[] {
  const nodes: Node[] = [];
  for (let rest = node.value; rest.length > 0;) {
    const next = read(rest);
    nodes.push(next.node);
    rest = next.rest;
  }
  return nodes;
}

const sequence = 0x30;

// Object identifiers, as the hex of their encoded content.
const signatureHashes: Record<string, "SHA-256" | "SHA-384"> = {
  "2a8648ce3d040302": "SHA-256", // ecdsa-with-SHA256
  "2a8648ce3d040303": "SHA-384", // ecdsa-with-SHA384
};
const curves: Record<string, "P-256" | "P-384"> = {
  "2a8648ce3d030107": "P-256", // prime256v1
  "2b81040022": "P-384", // secp384r1
};
const ecPublicKey = "2a8648ce3d0201";
const basicConstraints = "551d13";
const keyUsage = "551d0f";
export const nonceExtension = "2a864886f763640802"; // Apple nonce, 1.2.840.113635.100.8.2
const knownCriticalExtensions = new Set([
  basicConstraints,
  keyUsage,
  "551d25", // extended key usage
  "551d0e", // subject key identifier
  "551d23", // authority key identifier
  nonceExtension,
]);

export type Certificate = {
  /** The signed bytes: the raw TBSCertificate. */
  tbs: Uint8Array;
  signatureHash: "SHA-256" | "SHA-384";
  /** DER `ECDSA-Sig-Value`. */
  signature: Uint8Array;
  issuer: Uint8Array;
  subject: Uint8Array;
  notBefore: number;
  notAfter: number;
  spki: Uint8Array;
  curve: "P-256" | "P-384";
  /** The uncompressed EC point. */
  publicKey: Uint8Array;
  isCertificateAuthority: boolean;
  /** Undefined if the certificate has no Key Usage extension. */
  canSignCertificates: boolean | undefined;
  /** Each extension's value, keyed by the hex of its object identifier. */
  extensions: Map<string, Uint8Array>;
};

function bitString(node: Node | undefined, allowUnusedBits = false): Uint8Array {
  if (node?.tag !== 0x03 || node.value.length < 2) throw new Error("der");
  const unused = node.value[0]!;
  if (unused > (allowUnusedBits ? 7 : 0) || (node.value.at(-1)! & ((1 << unused) - 1)) !== 0)
    throw new Error("der");
  return node.value.subarray(1);
}

function derBoolean(node: Node): boolean {
  if (
    node.tag !== 0x01 ||
    node.value.length !== 1 ||
    (node.value[0] !== 0 && node.value[0] !== 0xff)
  )
    throw new Error("der");
  return node.value[0] === 0xff;
}

/** `YYMMDDHHMMSSZ` (UTCTime) or `YYYYMMDDHHMMSSZ` (GeneralizedTime), as RFC 5280 writes validity. */
function time(node: Node | undefined): number {
  const text = String.fromCharCode(...(node?.value ?? []));
  const match =
    node?.tag === 0x17
      ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/u.exec(text)
      : node?.tag === 0x18
        ? /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/u.exec(text)
        : null;
  if (!match) throw new Error("der");
  const [year, month, day, hour, minute, second] = match.slice(1).map(Number) as [
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const fullYear = node?.tag === 0x18 ? year : year < 50 ? 2_000 + year : 1_900 + year;
  return Date.UTC(fullYear, month - 1, day, hour, minute, second);
}

export function parseCertificate(bytes: Uint8Array): Certificate {
  const [tbs, algorithm, signature, ...extra] = children(parse(bytes, sequence));
  if (tbs?.tag !== sequence || algorithm?.tag !== sequence || extra.length > 0)
    throw new Error("der");
  // ECDSA AlgorithmIdentifiers contain only the OID, without parameters.
  const signatureHash = signatureHashes[bytesToHex(parse(algorithm.value, 0x06).value)];
  const [version, , signedAlgorithm, issuer, validity, subject, spki, ...optional] = children(tbs);
  if (
    version?.tag !== 0xa0 ||
    !bytesEqual(parse(version.value, 0x02).value, Uint8Array.of(2)) ||
    !signedAlgorithm ||
    !bytesEqual(signedAlgorithm.raw, algorithm.raw) ||
    !issuer ||
    !validity ||
    !subject ||
    !spki ||
    !signatureHash
  )
    throw new Error("der");
  const [notBefore, notAfter] = children(validity);
  const [keyAlgorithm, point] = children(spki);
  const [keyType, curveId] = keyAlgorithm ? children(keyAlgorithm) : [];
  const curve = curves[bytesToHex(curveId?.value ?? new Uint8Array())];
  if (bytesToHex(keyType?.value ?? new Uint8Array()) !== ecPublicKey || !curve)
    throw new Error("der");
  const extensions = new Map<string, Uint8Array>();
  const [wrapper, ...other] = optional.filter((node) => node.tag === 0xa3);
  if (other.length) throw new Error("der");
  for (const extension of wrapper ? children(parse(wrapper.value, sequence)) : []) {
    const parts = children(extension);
    const [id, value] = [parts[0], parts.at(-1)];
    if (extension.tag !== sequence || id?.tag !== 0x06 || value?.tag !== 0x04 || parts.length > 3)
      throw new Error("der");
    const oid = bytesToHex(id.value);
    const critical = parts.length === 3 && derBoolean(parts[1]!);
    if (extensions.has(oid) || (critical && !knownCriticalExtensions.has(oid)))
      throw new Error("der");
    extensions.set(oid, value.value);
  }
  const constraints = extensions.get(basicConstraints);
  const authority = constraints ? children(parse(constraints, sequence))[0] : undefined;
  const usage = extensions.get(keyUsage);
  // RFC 5280 numbers the bits from the most significant bit. keyCertSign is bit 5.
  const canSignCertificates = usage
    ? (bitString(parse(usage, 0x03), true)[0]! & 0x04) !== 0
    : undefined;
  return {
    tbs: tbs.raw,
    signatureHash,
    signature: bitString(signature),
    issuer: issuer.raw,
    subject: subject.raw,
    notBefore: time(notBefore),
    notAfter: time(notAfter),
    spki: spki.raw,
    curve,
    publicKey: bitString(point),
    isCertificateAuthority: authority?.tag === 0x01 && derBoolean(authority),
    canSignCertificates,
    extensions,
  };
}

/** A DER `ECDSA-Sig-Value` as the fixed-width `r || s` WebCrypto verifies. */
export function rawEcdsaSignature(der: Uint8Array, size: number): Uint8Array<ArrayBuffer> {
  const integers = children(parse(der, sequence));
  if (integers.length !== 2) throw new Error("der");
  const raw = new Uint8Array(size * 2);
  for (const [index, integer] of integers.entries()) {
    let digits = integer.value;
    if (integer.tag !== 0x02 || !digits.length || digits[0]! >= 0x80) throw new Error("der");
    // A positive integer whose top bit is set carries one leading zero.
    if (digits[0] === 0) {
      if (digits.length === 1 || digits[1]! < 0x80) throw new Error("der");
      digits = digits.subarray(1);
    }
    if (digits.length > size) throw new Error("der");
    raw.set(digits, size * (index + 1) - digits.length);
  }
  return raw;
}

/** A certificate issued this moment is valid by its issuer's clock, which may run a little ahead of this one. */
const clockSkewMs = 5 * 60 * 1_000;

/** Whether `issuer` is a certificate authority that issued `certificate` and both are valid at `now`. */
export async function issuedBy(
  certificate: Certificate,
  issuer: Certificate,
  now: number,
): Promise<boolean> {
  if (
    !issuer.isCertificateAuthority ||
    issuer.canSignCertificates === false ||
    !bytesEqual(certificate.issuer, issuer.subject) ||
    [certificate, issuer].some(
      (each) => now + clockSkewMs < each.notBefore || now - clockSkewMs > each.notAfter,
    )
  ) {
    return false;
  }
  const key = await crypto.subtle.importKey(
    "spki",
    Uint8Array.from(issuer.spki),
    { name: "ECDSA", namedCurve: issuer.curve },
    false,
    ["verify"],
  );
  return await crypto.subtle.verify(
    { name: "ECDSA", hash: certificate.signatureHash },
    key,
    rawEcdsaSignature(certificate.signature, issuer.curve === "P-256" ? 32 : 48),
    Uint8Array.from(certificate.tbs),
  );
}

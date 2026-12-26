import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import { createHash, webcrypto } from "node:crypto";

// A stand-in for Apple's App Attest service and one device's Secure Enclave key. The certificates come from
// an X.509 library the intake does not use, so the intake's own parser is checked against an independent encoder.
x509.cryptoProvider.set(webcrypto as Crypto);

export const appId = "TEAM123456.dev.example.leonida";
const day = 24 * 60 * 60 * 1_000;
const sha256 = (...parts: (Uint8Array | string)[]) => {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest());
};

type Cbor = number | string | Uint8Array | Cbor[] | { [key: string]: Cbor };

function cbor(value: Cbor): Uint8Array {
  const head = (major: number, length: number) =>
    length < 24
      ? [(major << 5) | length]
      : length < 256
        ? [(major << 5) | 24, length]
        : [(major << 5) | 25, length >> 8, length & 0xff];
  if (typeof value === "number") return Uint8Array.from(head(0, value));
  if (typeof value === "string")
    return Uint8Array.from([...head(3, Buffer.byteLength(value)), ...Buffer.from(value)]);
  if (value instanceof Uint8Array) return Uint8Array.from([...head(2, value.length), ...value]);
  if (Array.isArray(value))
    return Uint8Array.from([...head(4, value.length), ...value.flatMap((item) => [...cbor(item)])]);
  const entries = Object.entries(value);
  return Uint8Array.from([
    ...head(5, entries.length),
    ...entries.flatMap(([key, item]) => [...cbor(key), ...cbor(item)]),
  ]);
}

/** WebCrypto's fixed-width `r || s` as the DER signature a Secure Enclave returns. */
function derSignature(raw: Uint8Array): Uint8Array {
  const integer = (bytes: Uint8Array) => {
    let digits = [...bytes];
    while (digits.length > 1 && digits[0] === 0) digits = digits.slice(1);
    if (digits[0]! & 0x80) digits = [0, ...digits];
    return [0x02, digits.length, ...digits];
  };
  const body = [
    ...integer(raw.subarray(0, raw.length / 2)),
    ...integer(raw.subarray(raw.length / 2)),
  ];
  return Uint8Array.from([0x30, body.length, ...body]);
}

const ecdsa = (namedCurve: "P-256" | "P-384") =>
  webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve }, true, [
    "sign",
    "verify",
  ]) as Promise<CryptoKeyPair>;

/** A root and one intermediate shaped like Apple's: P-384 keys, the root self-signed with SHA-384. */
export async function createAuthority(
  at: number,
  intermediateValidForMs = 365 * day,
  intermediateUsage?: x509.KeyUsageFlags,
) {
  const [rootKeys, intermediateKeys] = [await ecdsa("P-384"), await ecdsa("P-384")];
  const validity = { notBefore: new Date(at - 365 * day), notAfter: new Date(at + 365 * day) };
  const authority = [new x509.BasicConstraintsExtension(true, undefined, true)];
  const root = await x509.X509CertificateGenerator.createSelfSigned({
    name: "CN=Synthetic App Attestation Root CA",
    keys: rootKeys,
    ...validity,
    signingAlgorithm: { name: "ECDSA", hash: "SHA-384" },
    extensions: authority,
  });
  const intermediate = await x509.X509CertificateGenerator.create({
    subject: "CN=Synthetic App Attestation CA 1",
    issuer: root.subject,
    publicKey: intermediateKeys.publicKey,
    signingKey: rootKeys.privateKey,
    ...validity,
    notAfter: new Date(at + intermediateValidForMs),
    signingAlgorithm: { name: "ECDSA", hash: "SHA-384" },
    extensions:
      intermediateUsage === undefined
        ? authority
        : [...authority, new x509.KeyUsagesExtension(intermediateUsage, true)],
  });
  return { root: new Uint8Array(root.rawData), intermediate, intermediateKeys };
}
export type Authority = Awaited<ReturnType<typeof createAuthority>>;

export type AttestOptions = {
  appId?: string;
  environment?: "appattest\0\0\0\0\0\0\0" | "appattestdevelop";
  /** The challenge the credential certificate commits to, when it differs from the one presented. */
  certifiedChallenge?: string;
  /** The key the certificate certifies, when it is not this device's. */
  certifiedKey?: CryptoKey;
  /** The certificate's validity ends this long after `at`. */
  validForMs?: number;
  initialCounter?: number;
  leafExtension?: x509.Extension;
};

/** One install's App Attest key, with the counter its Secure Enclave keeps. */
export async function createDevice() {
  const keys = await ecdsa("P-256");
  const publicKey = new Uint8Array(await webcrypto.subtle.exportKey("raw", keys.publicKey));
  const keyId = sha256(publicKey);
  let counter = 0;
  return {
    publicKey: keys.publicKey,
    keyId: Buffer.from(keyId).toString("base64"),
    /** `DCAppAttestService.attestKey` for `challenge`, issued at `at`, base64. */
    async attest(authority: Authority, challenge: string, at: number, options: AttestOptions = {}) {
      const initialCounter = Buffer.alloc(4);
      initialCounter.writeUInt32BE(options.initialCounter ?? 0);
      const authData = Uint8Array.from([
        ...sha256(options.appId ?? appId),
        0x40,
        ...initialCounter,
        ...Buffer.from(options.environment ?? "appattest\0\0\0\0\0\0\0", "latin1"),
        0,
        32,
        ...keyId,
        ...cbor({ kty: "EC2" }),
      ]);
      const nonce = sha256(authData, sha256(options.certifiedChallenge ?? challenge));
      const credential = await x509.X509CertificateGenerator.create({
        subject: `CN=${Buffer.from(keyId).toString("hex")}`,
        issuer: authority.intermediate.subject,
        publicKey: options.certifiedKey ?? keys.publicKey,
        signingKey: authority.intermediateKeys.privateKey,
        notBefore: new Date(at - day),
        notAfter: new Date(at + (options.validForMs ?? 3 * day)),
        signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
        // SEQUENCE { [1] { OCTET STRING nonce } }
        extensions: [
          ...(options.leafExtension ? [options.leafExtension] : []),
          new x509.Extension(
            "1.2.840.113635.100.8.2",
            false,
            Uint8Array.from([0x30, 0x24, 0xa1, 0x22, 0x04, 0x20, ...nonce]),
          ),
        ],
      });
      return Buffer.from(
        cbor({
          fmt: "apple-appattest",
          attStmt: {
            x5c: [
              new Uint8Array(credential.rawData),
              new Uint8Array(authority.intermediate.rawData),
            ],
            receipt: new Uint8Array(8),
          },
          authData,
        }),
      ).toString("base64");
    },
    /** `DCAppAttestService.generateAssertion` over `clientData`, base64. Each call advances the counter. */
    async assert(clientData: string, options: { appId?: string } = {}) {
      counter += 1;
      const authenticatorData = Uint8Array.from([
        ...sha256(options.appId ?? appId),
        0x40,
        counter >>> 24,
        (counter >>> 16) & 0xff,
        (counter >>> 8) & 0xff,
        counter & 0xff,
      ]);
      const signature = derSignature(
        new Uint8Array(
          await webcrypto.subtle.sign(
            { name: "ECDSA", hash: "SHA-256" },
            keys.privateKey,
            sha256(authenticatorData, sha256(clientData)),
          ),
        ),
      );
      return Buffer.from(cbor({ signature, authenticatorData })).toString("base64");
    },
  };
}
export type Device = Awaited<ReturnType<typeof createDevice>>;

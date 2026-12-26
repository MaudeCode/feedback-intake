import { expect, it } from "vitest";
import { appAttestRoot } from "../convex/lib/appAttestRoot";
import { issuedBy, parseCertificate, rawEcdsaSignature } from "../convex/lib/der";
import { appleIntermediate, appleLeaf } from "./appleAttestChain";

it("accepts Apple's sample credential and intermediate under the shipped root", async () => {
  const now = Date.parse("2026-04-21T12:00:00Z");
  const [leaf, intermediate, root] = [appleLeaf, appleIntermediate, appAttestRoot].map((der) =>
    parseCertificate(Buffer.from(der, "base64")),
  );
  expect(leaf.isCertificateAuthority).toBe(false);
  expect(leaf.canSignCertificates).toBe(false);
  expect(intermediate.canSignCertificates).toBe(true);
  expect(root.canSignCertificates).toBe(true);
  expect(await issuedBy(leaf, intermediate, now)).toBe(true);
  expect(await issuedBy(intermediate, root, now)).toBe(true);
});

it.each([
  ["v1", "a003020102", "a003020100"],
  ["v2", "a003020102", "a003020101"],
  ["mismatched signature algorithms", "06082a8648ce3d040302", "06082a8648ce3d040303"],
  ["a malformed critical boolean", "0603551d130101ff04023000", "0603551d0e0102ffff040100"],
])("refuses %s during certificate parsing", (_, original, replacement) => {
  // Change the first occurrence only (the signed algorithm precedes the outer one).
  const leaf = Buffer.from(appleLeaf, "base64");
  const modified = leaf.toString("hex").replace(original, replacement);
  expect(() => parseCertificate(Buffer.from(modified, "hex"))).toThrow("der");
  expect(parseCertificate(leaf).curve).toBe("P-256");
});

it.each([
  ["long form for short length", "308106020101020102"],
  ["leading zero in length", "30820006020101020102"],
  ["empty integer", "30050200020102"],
  ["negative integer", "3006020180020102"],
  ["zero integer", "3006020100020102"],
  ["redundant sign byte", "300702020001020102"],
])("refuses a DER signature with %s", (_, hex) => {
  expect(() => rawEcdsaSignature(Buffer.from(hex, "hex"), 2)).toThrow("der");
  expect([...rawEcdsaSignature(Buffer.from("300702020080020102", "hex"), 2)]).toEqual([
    0, 128, 0, 2,
  ]);
});

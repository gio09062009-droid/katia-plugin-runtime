import { createPublicKey, verify as verifySignature } from "node:crypto";

const isBytes = (value) => value instanceof Uint8Array;

/**
 * Verify an Ed25519 signature over the exact manifest bytes.
 *
 * publicKeyPem must be selected from a trusted/pinned key source by the
 * caller. Verify the signature before parsing or acting on manifest content.
 * This function does not establish key trust, key rotation, revocation, or
 * package safety.
 */
export function verifySignedManifest({ manifestBytes, signatureBase64, publicKeyPem } = {}) {
  if (!isBytes(manifestBytes)) {
    return { valid: false, reason: "invalid_manifest_bytes" };
  }

  if (
    typeof signatureBase64 !== "string" ||
    !/^[A-Za-z0-9+/]{86}==$/.test(signatureBase64)
  ) {
    return { valid: false, reason: "invalid_signature_encoding" };
  }

  const signature = Buffer.from(signatureBase64, "base64");
  if (
    signature.length !== 64 ||
    signature.toString("base64") !== signatureBase64
  ) {
    return { valid: false, reason: "invalid_signature_encoding" };
  }

  if (typeof publicKeyPem !== "string" || publicKeyPem.length === 0) {
    return { valid: false, reason: "trusted_key_unavailable" };
  }

  try {
    const publicKey = createPublicKey(publicKeyPem);
    if (publicKey.asymmetricKeyType !== "ed25519") {
      return { valid: false, reason: "unsupported_signing_key" };
    }

    const valid = verifySignature(
      null,
      Buffer.from(manifestBytes),
      publicKey,
      signature
    );

    return valid
      ? { valid: true, reason: "signature_valid" }
      : { valid: false, reason: "signature_invalid" };
  } catch {
    return { valid: false, reason: "signature_verification_failed" };
  }
}

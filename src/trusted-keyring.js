import { createPublicKey } from "node:crypto";
import { verifySignedManifest } from "./signed-manifest.js";

const KEY_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,127}$/;

function normalizeKey(record) {
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    throw new TypeError("Invalid trusted key record");
  }
  const { keyId, algorithm, publicKeyPem, status, purpose, notBefore, notAfter } = record;
  if (typeof keyId !== "string" || !KEY_ID_PATTERN.test(keyId)) {
    throw new TypeError("Invalid trusted key ID");
  }
  if (algorithm !== "Ed25519" || purpose !== "manifest-signing") {
    throw new TypeError("Unsupported trusted key policy");
  }
  if (status !== "active" && status !== "revoked") {
    throw new TypeError("Invalid trusted key status");
  }
  if (typeof publicKeyPem !== "string" || publicKeyPem.length === 0) {
    throw new TypeError("Missing trusted public key");
  }
  if (!Number.isSafeInteger(notBefore) || !Number.isSafeInteger(notAfter) || notBefore >= notAfter) {
    throw new TypeError("Invalid trusted key validity window");
  }

  const parsed = createPublicKey(publicKeyPem);
  if (parsed.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Trusted key must be Ed25519");
  }

  return Object.freeze({
    keyId,
    publicKeyPem,
    status,
    notBefore,
    notAfter
  });
}

/**
 * Build an immutable snapshot of an authenticated/pinned key registry.
 * The caller is responsible for the authenticity and secure distribution
 * of the records supplied here.
 */
export function createTrustedKeyring({ keys, now = () => Date.now() } = {}) {
  if (!Array.isArray(keys) || typeof now !== "function") {
    throw new TypeError("Invalid trusted keyring configuration");
  }

  const registry = new Map();
  for (const input of keys) {
    const key = normalizeKey(input);
    if (registry.has(key.keyId)) {
      throw new TypeError("Duplicate trusted key ID");
    }
    registry.set(key.keyId, key);
  }

  return Object.freeze({
    verify({ keyId, manifestBytes, signatureBase64 } = {}) {
      if (typeof keyId !== "string" || !KEY_ID_PATTERN.test(keyId)) {
        return { valid: false, reason: "invalid_key_id" };
      }

      const key = registry.get(keyId);
      if (!key) {
        return { valid: false, reason: "unknown_key" };
      }
      if (key.status !== "active") {
        return { valid: false, reason: "key_revoked" };
      }

      let currentTime;
      try {
        currentTime = now();
      } catch {
        return { valid: false, reason: "trusted_time_unavailable" };
      }
      if (!Number.isSafeInteger(currentTime)) {
        return { valid: false, reason: "trusted_time_unavailable" };
      }
      if (currentTime < key.notBefore) {
        return { valid: false, reason: "key_not_yet_valid" };
      }
      if (currentTime >= key.notAfter) {
        return { valid: false, reason: "key_expired" };
      }

      return verifySignedManifest({
        manifestBytes,
        signatureBase64,
        publicKeyPem: key.publicKeyPem
      });
    }
  });
}

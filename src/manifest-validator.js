const PLUGIN_ID = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*(?:\\.[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*)+$/;
const SEMVER = /^(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)(?:-((?:0|[1-9]\\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(?:\\.(?:0|[1-9]\\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?$/;
const SHA256 = /^sha256:[a-f0-9]{64}$/;
const PERMISSION = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*(?:\\.[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*)+$/;
const ALLOWED_FIELDS = new Set([
  "schema",
  "pluginId",
  "version",
  "packageDigest",
  "permissions",
  "name",
  "description"
]);

function issue(path, code) {
  return { path, code };
}

/**
 * Validate the proposed v1 Katia plugin manifest contract.
 * This validates structure and policy shape only; it does not authenticate,
 * sign, fetch, install, or execute a plugin.
 */
export function validatePluginManifest(manifest) {
  const errors = [];

  if (
    manifest === null ||
    typeof manifest !== "object" ||
    Array.isArray(manifest) ||
    (Object.getPrototypeOf(manifest) !== Object.prototype &&
      Object.getPrototypeOf(manifest) !== null)
  ) {
    return { valid: false, errors: [issue("$", "object_required")] };
  }

  for (const key of Object.keys(manifest)) {
    if (!ALLOWED_FIELDS.has(key)) errors.push(issue(key, "unknown_field"));
  }

  if (manifest.schema !== 1) errors.push(issue("schema", "unsupported_schema"));
  if (typeof manifest.pluginId !== "string" || !PLUGIN_ID.test(manifest.pluginId)) {
    errors.push(issue("pluginId", "invalid_plugin_id"));
  }
  if (typeof manifest.version !== "string" || !SEMVER.test(manifest.version)) {
    errors.push(issue("version", "invalid_semver"));
  }
  if (typeof manifest.packageDigest !== "string" || !SHA256.test(manifest.packageDigest)) {
    errors.push(issue("packageDigest", "invalid_sha256_digest"));
  }

  if (
    !Array.isArray(manifest.permissions) ||
    manifest.permissions.length < 1 ||
    manifest.permissions.length > 32
  ) {
    errors.push(issue("permissions", "invalid_permission_list"));
  } else {
    const seen = new Set();
    manifest.permissions.forEach((permission, index) => {
      if (typeof permission !== "string" || !PERMISSION.test(permission)) {
        errors.push(issue(`permissions[${index}]`, "invalid_permission"));
      } else if (seen.has(permission)) {
        errors.push(issue(`permissions[${index}]`, "duplicate_permission"));
      } else {
        seen.add(permission);
      }
    });
  }

  if (manifest.name !== undefined &&
      (typeof manifest.name !== "string" || manifest.name.trim().length === 0 || manifest.name.length > 80)) {
    errors.push(issue("name", "invalid_name"));
  }
  if (manifest.description !== undefined &&
      (typeof manifest.description !== "string" || manifest.description.length > 500)) {
    errors.push(issue("description", "invalid_description"));
  }

  return errors.length === 0
    ? { valid: true, errors: [] }
    : { valid: false, errors };
}

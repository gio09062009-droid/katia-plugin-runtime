const PLUGIN_ID = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*(?:\.[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*)+$/;
const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const SHA256 = /^sha256:[a-f0-9]{64}$/;
const PERMISSION = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*(?:\.[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*)+$/;
const ACTION_ID = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$/;
const ALLOWED_FIELDS = new Set([
  "schema",
  "pluginId",
  "version",
  "packageDigest",
  "permissions",
  "actions",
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
  if (typeof manifest.pluginId !== "string" || manifest.pluginId.length > 128 || !PLUGIN_ID.test(manifest.pluginId)) {
    errors.push(issue("pluginId", "invalid_plugin_id"));
  }
  if (typeof manifest.version !== "string" || manifest.version.length > 128 || !SEMVER.test(manifest.version)) {
    errors.push(issue("version", "invalid_semver"));
  }
  if (typeof manifest.packageDigest !== "string" || !SHA256.test(manifest.packageDigest)) {
    errors.push(issue("packageDigest", "invalid_sha256_digest"));
  }

  if (
    !Array.isArray(manifest.permissions) ||
    Object.keys(manifest.permissions).length !== manifest.permissions.length ||
    manifest.permissions.length < 1 ||
    manifest.permissions.length > 32
  ) {
    errors.push(issue("permissions", "invalid_permission_list"));
  } else {
    const seen = new Set();
    manifest.permissions.forEach((permission, index) => {
      if (typeof permission !== "string" || permission.length > 128 || !PERMISSION.test(permission)) {
        errors.push(issue("permissions[" + index + "]", "invalid_permission"));
      } else if (seen.has(permission)) {
        errors.push(issue("permissions[" + index + "]", "duplicate_permission"));
      } else {
        seen.add(permission);
      }
    });
  }

  if (manifest.actions !== undefined) {
    if (!Array.isArray(manifest.actions) || Object.keys(manifest.actions).length !== manifest.actions.length || manifest.actions.length > 64) {
      errors.push(issue("actions", "invalid_action_catalog"));
    } else {
      const actionIds = new Set();
      manifest.actions.forEach((action, index) => {
        const path = "actions[" + index + "]";
        if (action === null || typeof action !== "object" || Array.isArray(action) ||
            (Object.getPrototypeOf(action) !== Object.prototype && Object.getPrototypeOf(action) !== null) ||
            Reflect.ownKeys(action).length !== 2) {
          errors.push(issue(path, "action_object_required"));
          return;
        }
        for (const key of Object.keys(action)) {
          if (key !== "id" && key !== "requiredPermissions") {
            errors.push(issue(path + "." + key, "unknown_action_field"));
          }
        }
        if (typeof action.id !== "string" || action.id.length > 128 || !ACTION_ID.test(action.id)) {
          errors.push(issue(path + ".id", "invalid_action_id"));
        } else if (actionIds.has(action.id)) {
          errors.push(issue(path + ".id", "duplicate_action_id"));
        } else {
          actionIds.add(action.id);
        }
        const required = action.requiredPermissions;
        if (!Array.isArray(required) || Object.keys(required).length !== required.length || required.length > 32) {
          errors.push(issue(path + ".requiredPermissions", "invalid_action_permission_list"));
        } else {
          const seenPermissions = new Set();
          required.forEach((permission, permissionIndex) => {
            if (typeof permission !== "string" || permission.length > 128 || !PERMISSION.test(permission)) {
              errors.push(issue(path + ".requiredPermissions[" + permissionIndex + "]", "invalid_permission"));
            } else if (seenPermissions.has(permission)) {
              errors.push(issue(path + ".requiredPermissions[" + permissionIndex + "]", "duplicate_permission"));
            } else {
              seenPermissions.add(permission);
              if (!Array.isArray(manifest.permissions) || !manifest.permissions.includes(permission)) {
                errors.push(issue(path + ".requiredPermissions[" + permissionIndex + "]", "action_permission_not_declared"));
              }
            }
          });
        }
      });
    }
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

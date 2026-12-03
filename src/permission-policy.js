const isNonEmptyString = (value) =>
  typeof value === "string" &&
  value.length > 0 &&
  value.trim() === value;

const isPermissionList = (value) =>
  Array.isArray(value) &&
  Object.keys(value).length === value.length &&
  value.every(isNonEmptyString) &&
  new Set(value).size === value.length;

const isSubset = (subset, superset) =>
  subset.every((permission) => superset.includes(permission));
const sameSet = (left, right) =>
  left.length === right.length && isSubset(left, right);
const isActionCatalog = (actions) =>
  Array.isArray(actions) && Object.keys(actions).length === actions.length && actions.length <= 64 &&
  actions.every((item) => item && typeof item === "object" && !Array.isArray(item) &&
    Object.keys(item).length === 2 &&
    (Object.getPrototypeOf(item) === Object.prototype || Object.getPrototypeOf(item) === null) &&
    typeof item.id === "string" && isNonEmptyString(item.id) &&
    isPermissionList(item.requiredPermissions)) &&
  new Set(actions.map((item) => item.id)).size === actions.length;

const deny = (reason) => ({ allowed: false, reason });

/**
 * Evaluate one plugin action against trusted approval and installation data.
 *
 * This function is deliberately pure: it performs no I/O, loads no plugin
 * code, and assumes its records were obtained and authenticated by the
 * calling service. Missing or malformed data always results in denial.
 *
 * Required input:
 * {
 *   installation: { enabled, pluginId, version, hash, grantedPermissions },
 *   plugin: { id, version, hash, status, requestedPermissions },
 *   approval: { pluginId, version, hash, status },
 *   action: { requiredPermissions }
 * }
 */
export function evaluatePluginPermission(input) {
  if (!input || typeof input !== "object") {
    return deny("invalid_input");
  }

  const { installation, plugin, approval, action } = input;

  if (![installation, plugin, approval, action].every(
    (record) => record && typeof record === "object" && !Array.isArray(record)
  )) {
    return deny("missing_record");
  }

  if (installation.enabled !== true) {
    return deny("installation_disabled");
  }

  if (plugin.status !== "approved" || approval.status !== "approved") {
    return deny("plugin_not_approved");
  }

  if (![plugin.id, plugin.version, plugin.hash].every(isNonEmptyString)) {
    return deny("invalid_plugin_identity");
  }

  if (
    installation.pluginId !== plugin.id ||
    approval.pluginId !== plugin.id ||
    installation.version !== plugin.version ||
    approval.version !== plugin.version ||
    installation.hash !== plugin.hash ||
    approval.hash !== plugin.hash
  ) {
    return deny("identity_mismatch");
  }

  const requested = plugin.requestedPermissions;
  const granted = installation.grantedPermissions;
  const required = action.requiredPermissions;

  if (
    !isPermissionList(requested) ||
    !isPermissionList(granted) ||
    !isPermissionList(required)
  ) {
    return deny("invalid_permission_list");
  }

  if (!isActionCatalog(plugin.actions)) {
    return deny("invalid_action_catalog");
  }
  const declaredAction = plugin.actions.find((item) => item.id === action.id);
  if (!declaredAction) {
    return deny("action_not_declared");
  }
  if (!isPermissionList(required)) {
    return deny("invalid_permission_list");
  }
  if (!sameSet(declaredAction.requiredPermissions, required)) {
    return deny("action_manifest_mismatch");
  }

  if (!isSubset(granted, requested)) {
    return deny("grant_exceeds_request");
  }

  if (!isSubset(required, granted)) {
    return deny("permission_not_granted");
  }

  return { allowed: true, reason: "authorized" };
}

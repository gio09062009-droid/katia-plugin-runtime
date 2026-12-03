const deny = (reason) => ({ ok: false, reason });
const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isStringList = (value) => Array.isArray(value) && Object.keys(value).length === value.length && value.every((item) => typeof item === "string" && item.length > 0 && item.trim() === item) && new Set(value).size === value.length;
const isSubset = (subset, superset) => subset.every((item) => superset.includes(item));
const isActionCatalog = (actions) =>
  Array.isArray(actions) && Object.keys(actions).length === actions.length && actions.length <= 64 &&
  actions.every((item) => isRecord(item) && Object.keys(item).length === 2 &&
    (Object.getPrototypeOf(item) === Object.prototype || Object.getPrototypeOf(item) === null) &&
    typeof item.id === "string" && item.id.length > 0 && item.id.trim() === item.id &&
    isStringList(item.requiredPermissions)) &&
  new Set(actions.map((item) => item.id)).size === actions.length;
const sameSet = (left, right) =>
  left.length === right.length && left.every((item) => right.includes(item));
const sameActionCatalog = (signed, registered) =>
  isActionCatalog(signed) && isActionCatalog(registered) &&
  signed.length === registered.length &&
  signed.every((item) => {
    const match = registered.find((candidate) => candidate.id === item.id);
    return match && sameSet(item.requiredPermissions, match.requiredPermissions);
  });

/**
 * Orchestrates a proposed install lifecycle with injected trusted dependencies.
 * It never extracts, imports, or executes plugin code.
 */
export function createInstallSimulation({ verifyPackage, repository, permissionGate } = {}) {
  const methods = ["getPlugin", "getApproval", "createInstallation", "setInstallationEnabled"];
  if (typeof verifyPackage !== "function") throw new TypeError("package_verifier_required");
  if (!isRecord(repository) || !methods.every((name) => typeof repository[name] === "function")) {
    throw new TypeError("installation_repository_contract_invalid");
  }
  if (!isRecord(permissionGate) || typeof permissionGate.authorizeActivation !== "function") {
    throw new TypeError("permission_gate_required");
  }

  return Object.freeze({
    async install({ packageInput, grantedPermissions } = {}) {
      try {
        if (!isStringList(grantedPermissions)) return deny("invalid_granted_permissions");
        const verified = await verifyPackage(packageInput);
        if (!isRecord(verified) || verified.valid !== true || !isRecord(verified.manifest)) {
          return deny("package_not_verified");
        }
        const manifest = verified.manifest;
        const { pluginId, version, packageDigest, permissions } = manifest;
        if ([pluginId, version, packageDigest].some((v) => typeof v !== "string" || !v) ||
            verified.packageDigest !== packageDigest ||
            !isStringList(permissions) || permissions.length === 0) {
          return deny("verified_manifest_invalid");
        }
        if (!isSubset(grantedPermissions, permissions)) return deny("grant_exceeds_manifest");

        const [plugin, approval] = await Promise.all([
          repository.getPlugin(pluginId), repository.getApproval(pluginId)
        ]);
        if (!isRecord(plugin) || !isRecord(approval)) return deny("trusted_record_missing");
        if (plugin.id !== pluginId || plugin.version !== version || plugin.hash !== packageDigest ||
            approval.pluginId !== pluginId || approval.version !== version || approval.hash !== packageDigest) {
          return deny("trusted_identity_mismatch");
        }
        if (plugin.status !== "approved" || approval.status !== "approved") {
          return deny("plugin_not_approved");
        }
        if (!isStringList(plugin.requestedPermissions) || plugin.requestedPermissions.length === 0 ||
            !isSubset(permissions, plugin.requestedPermissions)) {
          return deny("manifest_permission_mismatch");
        }
        const signedActions = manifest.actions ?? [];
        const registeredActions = plugin.actions ?? [];
        if (!sameActionCatalog(signedActions, registeredActions)) {
          return deny("manifest_action_mismatch");
        }

        const installation = {
          pluginId, version, hash: packageDigest,
          grantedPermissions: [...grantedPermissions], enabled: false
        };
        const stored = await repository.createInstallation(installation);
        if (!isRecord(stored) || stored.enabled !== false) return deny("installation_not_created_disabled");
        return { ok: true, reason: "installed_disabled", installation: stored };
      } catch {
        return deny("installation_repository_unavailable");
      }
    },

    async activate({ pluginId, actionId, consent } = {}) {
      if (consent !== true) return deny("explicit_consent_required");
      if (typeof pluginId !== "string" || !pluginId || pluginId.trim() !== pluginId ||
          typeof actionId !== "string" || !actionId || actionId.trim() !== actionId) {
        return deny("invalid_activation_request");
      }
      try {
        const authorization = await permissionGate.authorizeActivation({ pluginId, actionId });
        if (!isRecord(authorization) || authorization.allowed !== true) {
          return deny("activation_authorization_denied");
        }
        const enabled = await repository.setInstallationEnabled(pluginId, true);
        if (!isRecord(enabled) || enabled.enabled !== true) {
          try { await repository.setInstallationEnabled(pluginId, false); } catch {}
          return deny("activation_state_not_saved");
        }
        return { ok: true, reason: "activation_authorized", enabled: true };
      } catch {
        try { await repository.setInstallationEnabled(pluginId, false); } catch {}
        return deny("activation_repository_unavailable");
      }
    }
  });
}

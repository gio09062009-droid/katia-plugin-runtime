import { evaluatePluginPermission } from "./permission-policy.js";

const deny = (reason) => ({ allowed: false, reason });
const isRecord = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const isIdentifier = (value) =>
  typeof value === "string" && value.length > 0 && value.trim() === value;
const isPrincipal = (value) =>
  isRecord(value) &&
  isIdentifier(value.issuer) &&
  isIdentifier(value.subject);

/**
 * Create a permission gate around an explicitly injected trusted-record
 * repository. The caller must supply a principal created by trusted server-side
 * authentication middleware, never by copying client request fields.
 *
 * The repository must scope installation lookup to the principal and return
 * authenticated records. This gate never executes plugin code.
 *
 * Repository contract:
 * - getInstallation({ issuer, subject, pluginId })
 * - getPlugin(pluginId)
 * - getApproval(pluginId)
 * - getAction(pluginId, actionId), returning an action with its canonical id
 *
 * The installation record must include ownerIssuer and ownerSubject.
 */
export function createPermissionGate(repository) {
  const methods = [
    "getInstallation",
    "getPlugin",
    "getApproval",
    "getAction"
  ];

  if (!isRecord(repository) || !methods.every(
    (method) => typeof repository[method] === "function"
  )) {
    throw new TypeError("repository_contract_invalid");
  }

  return Object.freeze({
    async authorize(request = {}) {
      if (!isRecord(request)) {
        return deny("invalid_request");
      }

      const { principal, pluginId, actionId } = request;
      if (!isPrincipal(principal) ||
          !isIdentifier(pluginId) ||
          !isIdentifier(actionId)) {
        return deny("invalid_request");
      }

      try {
        const [installation, plugin, approval, action] = await Promise.all([
          repository.getInstallation({
            issuer: principal.issuer,
            subject: principal.subject,
            pluginId
          }),
          repository.getPlugin(pluginId),
          repository.getApproval(pluginId),
          repository.getAction(pluginId, actionId)
        ]);

        if (![installation, plugin, approval, action].every(isRecord)) {
          return deny("trusted_record_missing");
        }

        // Bind the installation to the authenticated principal and exact request.
        if (installation.ownerIssuer !== principal.issuer ||
            installation.ownerSubject !== principal.subject) {
          return deny("installation_owner_mismatch");
        }
        if (installation.pluginId !== pluginId) {
          return deny("installation_plugin_mismatch");
        }
        if (plugin.id !== pluginId) {
          return deny("plugin_request_mismatch");
        }
        if (action.id !== actionId) {
          return deny("action_request_mismatch");
        }

        return evaluatePluginPermission({
          installation,
          plugin,
          approval,
          action
        });
      } catch {
        // Do not expose storage errors or accidentally fail open.
        return deny("trusted_record_unavailable");
      }
    }
  });
}

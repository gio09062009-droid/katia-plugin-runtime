import { evaluatePluginPermission } from "./permission-policy.js";

const deny = (reason) => ({ allowed: false, reason });
const isRecord = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const isIdentifier = (value) =>
  typeof value === "string" && value.length > 0 && value.trim() === value;

/**
 * Create a permission gate around an explicitly injected trusted-record
 * repository. The repository must authenticate its records before returning
 * them. This gate never executes plugin code.
 *
 * Repository contract:
 * - getInstallation(pluginId)
 * - getPlugin(pluginId)
 * - getApproval(pluginId)
 * - getAction(pluginId, actionId), returning an action with its canonical id and pluginId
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

      const { pluginId, actionId } = request;
      if (!isIdentifier(pluginId) || !isIdentifier(actionId)) {
        return deny("invalid_request");
      }

      try {
        const [installation, plugin, approval, action] = await Promise.all([
          repository.getInstallation(pluginId),
          repository.getPlugin(pluginId),
          repository.getApproval(pluginId),
          repository.getAction(pluginId, actionId)
        ]);

        if (![installation, plugin, approval, action].every(isRecord)) {
          return deny("trusted_record_missing");
        }

        // Bind the loaded records to the exact request, not merely to each other.
        if (plugin.id !== pluginId) {
          return deny("plugin_request_mismatch");
        }
        if (action.id !== actionId) {
          return deny("action_request_mismatch");
        }
        if (action.pluginId !== pluginId) {
          return deny("action_plugin_mismatch");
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

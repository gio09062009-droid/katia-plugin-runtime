import { evaluatePluginPermission } from "./permission-policy.js";

const deny = (reason) => ({ allowed: false, reason });
const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isIdentifier = (value) => typeof value === "string" && value.length > 0 && value.trim() === value && !/[\\u0000-\\u001f\\u007f]/.test(value);

/**
 * The injected repository must authenticate records and provide atomic state
 * transitions where required. This gate never executes plugin code.
 */
export function createPermissionGate(repository) {
  const methods = ["getInstallation", "getPlugin", "getApproval", "getAction"];
  if (!isRecord(repository) || !methods.every((method) => typeof repository[method] === "function")) {
    throw new TypeError("repository_contract_invalid");
  }

  async function evaluateRequest(request, { activation = false } = {}) {
    if (!isRecord(request)) return deny("invalid_request");
    const { pluginId, actionId } = request;
    if (!isIdentifier(pluginId) || !isIdentifier(actionId)) return deny("invalid_request");

    try {
      const [installation, plugin, approval, action] = await Promise.all([
        repository.getInstallation(pluginId),
        repository.getPlugin(pluginId),
        repository.getApproval(pluginId),
        repository.getAction(pluginId, actionId)
      ]);
      if (![installation, plugin, approval, action].every(isRecord)) return deny("trusted_record_missing");
      if (plugin.id !== pluginId) return deny("plugin_request_mismatch");
      if (action.id !== actionId) return deny("action_request_mismatch");
      if (action.pluginId !== pluginId) return deny("action_plugin_mismatch");
      if (activation && installation.enabled !== false) return deny("installation_not_disabled");

      const candidateInstallation = activation
        ? { ...installation, enabled: true }
        : installation;
      return evaluatePluginPermission({
        installation: candidateInstallation, plugin, approval, action
      });
    } catch {
      return deny("trusted_record_unavailable");
    }
  }

  return Object.freeze({
    authorize(request = {}) {
      return evaluateRequest(request);
    },
    /**
     * Checks whether a disabled installation could be enabled for this action.
     * It evaluates a local candidate record and never changes repository state.
     */
    authorizeActivation(request = {}) {
      return evaluateRequest(request, { activation: true });
    }
  });
}

const MAX_INPUT_BYTES = 16 * 1024;
const MAX_RESULT_BYTES = 16 * 1024;
const MAX_DEPTH = 8;
const MAX_NODES = 1000;
const MAX_ARRAY_ITEMS = 100;
const MAX_OBJECT_KEYS = 100;
const MAX_STRING_LENGTH = 4096;

const isRecord = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

const isText = (value, maxLength = 512) =>
  typeof value === "string" &&
  value.length > 0 &&
  value.length <= maxLength &&
  value.trim() === value;

const deny = (reason) => Object.freeze({
  executed: false,
  reason
});

const cloneJsonValue = (value, depth, state) => {
  state.nodes += 1;
  if (state.nodes > MAX_NODES || depth > MAX_DEPTH) {
    throw new TypeError("json_value_limits_exceeded");
  }

  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") {
    if (value.length > MAX_STRING_LENGTH) {
      throw new TypeError("json_string_too_large");
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("json_number_invalid");
    return value;
  }

  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype ||
        value.length > MAX_ARRAY_ITEMS ||
        Object.keys(value).length !== value.length ||
        Object.getOwnPropertySymbols(value).length > 0) {
      throw new TypeError("json_array_invalid");
    }
    if (state.active.has(value)) throw new TypeError("json_cycle_detected");
    state.active.add(value);
    const output = [];
    const descriptors = Object.getOwnPropertyDescriptors(value);
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = descriptors[index];
      if (!descriptor ||
          !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
        throw new TypeError("json_array_accessor_invalid");
      }
      output.push(cloneJsonValue(descriptor.value, depth + 1, state));
    }
    state.active.delete(value);
    return Object.freeze(output);
  }

  if (isRecord(value)) {
    const prototype = Object.getPrototypeOf(value);
    if ((prototype !== Object.prototype && prototype !== null) ||
        Object.getOwnPropertySymbols(value).length > 0) {
      throw new TypeError("json_object_invalid");
    }
    const keys = Object.keys(value);
    if (keys.length > MAX_OBJECT_KEYS ||
        keys.some((key) =>
          key === "__proto__" || key === "prototype" || key === "constructor")) {
      throw new TypeError("json_object_keys_invalid");
    }
    if (state.active.has(value)) throw new TypeError("json_cycle_detected");
    state.active.add(value);

    const output = Object.create(null);
    const descriptors = Object.getOwnPropertyDescriptors(value);
    for (const key of keys) {
      const descriptor = descriptors[key];
      if (!descriptor || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
        throw new TypeError("json_accessor_invalid");
      }
      output[key] = cloneJsonValue(descriptor.value, depth + 1, state);
    }
    state.active.delete(value);
    return Object.freeze(output);
  }

  throw new TypeError("json_value_type_invalid");
};

const sanitizeJson = (value, maxBytes) => {
  const clone = cloneJsonValue(value, 0, {
    nodes: 0,
    active: new WeakSet()
  });
  const serialized = JSON.stringify(clone);
  if (typeof serialized !== "string" ||
      new TextEncoder().encode(serialized).byteLength > maxBytes) {
    throw new RangeError("json_payload_too_large");
  }
  return clone;
};

/**
 * Dispatch authorized actions only to an externally isolated executor adapter.
 *
 * This component never loads or evaluates plugin code. The injected executor
 * must be a separately reviewed sandbox service that enforces CPU, memory,
 * time, network, and filesystem limits. This dispatcher alone is not a sandbox.
 */
export function createIsolatedExecutionDispatcher({
  permissionGate,
  sandboxExecutor
} = {}) {
  if (!permissionGate ||
      typeof permissionGate.authorize !== "function" ||
      !sandboxExecutor ||
      typeof sandboxExecutor.execute !== "function") {
    throw new TypeError("execution_dispatcher_configuration_invalid");
  }

  return Object.freeze({
    async dispatch({
      principal,
      pluginId,
      actionId,
      input = {},
      requestId
    } = {}) {
      if (!isRecord(principal) ||
          !isText(principal.issuer) ||
          !isText(principal.subject) ||
          !isText(pluginId, 128) ||
          !isText(actionId, 128) ||
          !isText(requestId, 128) ||
          !isRecord(input)) {
        return deny("invalid_request");
      }

      let safeInput;
      try {
        safeInput = sanitizeJson(input, MAX_INPUT_BYTES);
      } catch {
        return deny("invalid_action_input");
      }

      let authorization;
      try {
        authorization = await permissionGate.authorize({
          principal,
          pluginId,
          actionId
        });
      } catch {
        return deny("authorization_unavailable");
      }

      if (!authorization || authorization.allowed !== true) {
        return deny(
          isText(authorization?.reason, 128)
            ? authorization.reason
            : "permission_denied"
        );
      }

      if (!isText(authorization.pluginVersion, 64) ||
          !isText(authorization.packageSha256, 128)) {
        return deny("authorized_package_identity_missing");
      }

      let execution;
      try {
        execution = await sandboxExecutor.execute(Object.freeze({
          principal: Object.freeze({
            issuer: principal.issuer,
            subject: principal.subject
          }),
          pluginId,
          pluginVersion: authorization.pluginVersion,
          packageSha256: authorization.packageSha256,
          actionId,
          input: safeInput,
          requestId
        }));
      } catch {
        return deny("sandbox_execution_unavailable");
      }

      if (!isRecord(execution) ||
          execution.ok !== true ||
          !Object.prototype.hasOwnProperty.call(execution, "output")) {
        return deny("sandbox_execution_failed");
      }

      try {
        const output = sanitizeJson(execution.output, MAX_RESULT_BYTES);
        return Object.freeze({
          executed: true,
          output
        });
      } catch {
        return deny("sandbox_result_invalid");
      }
    }
  });
}

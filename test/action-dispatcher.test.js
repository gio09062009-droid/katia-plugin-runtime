import test from "node:test";
import assert from "node:assert/strict";
import { createActionDispatcher } from "../src/action-dispatcher.js";

function gate(allowed = true) {
  const state = { calls: 0 };
  return {
    state,
    permissionGate: {
      async authorize(request) {
        state.calls++;
        return allowed ? { allowed: true, reason: "authorized" } :
          { allowed: false, reason: "permission_not_granted" };
      }
    }
  };
}

test("rejects handler configuration with accessor or extra properties", () => {
  const { permissionGate } = gate();
  const accessor = { pluginId: "com.katia.demo", actionId: "run" };
  Object.defineProperty(accessor, "handler", { enumerable: true, get() { throw new Error("getter"); } });
  assert.throws(() => createActionDispatcher({ permissionGate, handlers: [accessor] }),
    /host_handler_record_invalid/);
  const extra = { pluginId: "com.katia.demo", actionId: "run", handler: async () => true, extra: true };
  assert.throws(() => createActionDispatcher({ permissionGate, handlers: [extra] }),
    /host_handler_record_invalid/);
});

test("dispatches only through a registered host handler after authorization", async () => {
  const { permissionGate, state } = gate();
  let handlerCalls = 0;
  const dispatcher = createActionDispatcher({
    permissionGate,
    handlers: [{
      pluginId: "com.katia.demo", actionId: "notify",
      async handler(context) {
        handlerCalls++;
        return { accepted: true, message: context.input.message };
      }
    }]
  });
  const result = await dispatcher.dispatch({
    pluginId: "com.katia.demo", actionId: "notify", input: { message: "hello" }
  });
  assert.equal(result.ok, true);
  assert.equal(result.result.message, "hello");
  assert.equal(state.calls, 1);
  assert.equal(handlerCalls, 1);
});

test("denied authorization never calls the host handler", async () => {
  const { permissionGate, state } = gate(false);
  let handlerCalls = 0;
  const dispatcher = createActionDispatcher({
    permissionGate,
    handlers: [{ pluginId: "com.katia.demo", actionId: "notify", handler: async () => {
      handlerCalls++; return { ok: true };
    }}]
  });
  const result = await dispatcher.dispatch({ pluginId: "com.katia.demo", actionId: "notify" });
  assert.equal(result.reason, "action_not_authorized");
  assert.equal(handlerCalls, 0);
  assert.equal(state.calls, 1);
});

test("authorization is checked on every invocation", async () => {
  let allowed = true;
  let calls = 0;
  const dispatcher = createActionDispatcher({
    permissionGate: { async authorize() { calls++; return { allowed }; } },
    handlers: [{ pluginId: "com.katia.demo", actionId: "ping", handler: async () => "pong" }]
  });
  assert.equal((await dispatcher.dispatch({ pluginId: "com.katia.demo", actionId: "ping" })).ok, true);
  allowed = false;
  assert.equal((await dispatcher.dispatch({ pluginId: "com.katia.demo", actionId: "ping" })).reason,
    "action_not_authorized");
  assert.equal(calls, 2);
});

test("rejects control characters in action identifiers before authorization", async () => {
  const { permissionGate, state } = gate();
  const dispatcher = createActionDispatcher({
    permissionGate,
    handlers: [{ pluginId: "com.katia.demo", actionId: "run", handler: async () => true }]
  });
  const result = await dispatcher.dispatch({
    pluginId: "com.katia.demo\u0000.other", actionId: "run"
  });
  assert.equal(result.reason, "invalid_action_request");
  assert.equal(state.calls, 0);
});

test("rejects invalid, cyclic, oversized, and accessor-based inputs", async () => {
  const { permissionGate } = gate();
  const dispatcher = createActionDispatcher({
    permissionGate,
    handlers: [{ pluginId: "com.katia.demo", actionId: "run", handler: async () => true }]
  });
  const cyclic = {}; cyclic.self = cyclic;
  const accessor = {};
  Object.defineProperty(accessor, "secret", { enumerable: true, get() { throw new Error("getter"); } });
  for (const input of [() => {}, cyclic, accessor, { text: "x".repeat(5000) }, { nested: { a: { b: { c: { d: { e: { f: { g: { h: 1 } } } } } } } } }]) {
    assert.equal((await dispatcher.dispatch({ pluginId: "com.katia.demo", actionId: "run", input })).reason,
      "action_input_invalid");
  }
});

test("rejects control characters in JSON object keys", async () => {
  const { permissionGate } = gate();
  const dispatcher = createActionDispatcher({
    permissionGate,
    handlers: [{ pluginId: "com.katia.demo", actionId: "run", handler: async () => true }]
  });
  const input = { ["bad\u0000key"]: "value" };
  assert.equal((await dispatcher.dispatch({
    pluginId: "com.katia.demo", actionId: "run", input
  })).reason, "action_input_invalid");
});

test("rejects prototype-pollution keys and non-JSON object types", async () => {
  const { permissionGate } = gate();
  const dispatcher = createActionDispatcher({
    permissionGate,
    handlers: [{ pluginId: "com.katia.demo", actionId: "run", handler: async () => true }]
  });
  assert.equal((await dispatcher.dispatch({
    pluginId: "com.katia.demo", actionId: "run", input: JSON.parse('{"__proto__":{"polluted":true}}')
  })).reason, "action_input_invalid");
  assert.equal((await dispatcher.dispatch({
    pluginId: "com.katia.demo", actionId: "run", input: new Date()
  })).reason, "action_input_invalid");
});

test("rejects unknown handlers and duplicate handler registrations", async () => {
  const { permissionGate } = gate();
  const dispatcher = createActionDispatcher({
    permissionGate,
    handlers: [{ pluginId: "com.katia.demo", actionId: "known", handler: async () => true }]
  });
  assert.equal((await dispatcher.dispatch({ pluginId: "com.katia.demo", actionId: "missing" })).reason,
    "host_handler_unavailable");
  assert.throws(() => createActionDispatcher({
    permissionGate,
    handlers: [
      { pluginId: "com.katia.demo", actionId: "same", handler: async () => true },
      { pluginId: "com.katia.demo", actionId: "same", handler: async () => false }
    ]
  }), /duplicate_host_handler/);
});

test("rejects cyclic and accessor-based host output", async () => {
  const { permissionGate } = gate();
  const cyclic = {}; cyclic.self = cyclic;
  const dispatcher = createActionDispatcher({
    permissionGate,
    handlers: [{ pluginId: "com.katia.demo", actionId: "bad-output", handler: async () => cyclic }]
  });
  assert.equal((await dispatcher.dispatch({
    pluginId: "com.katia.demo", actionId: "bad-output"
  })).reason, "host_handler_failed");
});

test("hides handler exceptions and rejects invalid host output", async () => {
  const { permissionGate } = gate();
  const broken = createActionDispatcher({
    permissionGate,
    handlers: [{ pluginId: "com.katia.demo", actionId: "throw", handler: async () => {
      throw new Error("private host internals");
    }}]
  });
  assert.equal((await broken.dispatch({ pluginId: "com.katia.demo", actionId: "throw" })).reason,
    "host_handler_failed");

  const oversized = createActionDispatcher({
    permissionGate, maxOutputBytes: 8,
    handlers: [{ pluginId: "com.katia.demo", actionId: "large", handler: async () => "x".repeat(100) }]
  });
  assert.equal((await oversized.dispatch({ pluginId: "com.katia.demo", actionId: "large" })).reason,
    "host_handler_failed");
});

test("passes a frozen, sanitized copy to the host handler", async () => {
  const { permissionGate } = gate();
  let received;
  const dispatcher = createActionDispatcher({
    permissionGate,
    handlers: [{ pluginId: "com.katia.demo", actionId: "freeze", handler: async (context) => {
      received = context;
      return { frozen: Object.isFrozen(context) && Object.isFrozen(context.input) };
    }}]
  });
  const input = { nested: { value: 1 } };
  const result = await dispatcher.dispatch({ pluginId: "com.katia.demo", actionId: "freeze", input });
  assert.equal(result.ok, true);
  assert.equal(result.result.frozen, true);
  assert.equal(Object.getPrototypeOf(received.input), null);
  assert.equal(input.nested.value, 1);
});

test("requires valid dispatcher configuration", () => {
  assert.throws(() => createActionDispatcher({ handlers: [] }), /permission_gate_required/);
  assert.throws(() => createActionDispatcher({ permissionGate: { authorize() {} }, handlers: "bad" }),
    /dispatcher_configuration_invalid/);
});

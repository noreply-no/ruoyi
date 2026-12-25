import { test } from "node:test";
import assert from "node:assert/strict";

const store = new Map();
globalThis.localStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: (k) => store.delete(k),
};
const mod = await import("../public/chat-prefs.js");

test("send mode default and parsing", () => {
  assert.equal(mod.getChatSendMode(), "enter");
  assert.equal(mod.parseChatSendMode("bogus"), "enter");
  assert.equal(mod.parseChatSendMode("CTRL-ENTER"), "ctrl-enter");
});

test("send mode persisted and subscribers notified", () => {
  let notified = 0;
  const unsub = mod.subscribeChatSendMode(() => notified++);
  mod.setChatSendMode("ctrl-enter");
  assert.equal(mod.getChatSendMode(), "ctrl-enter");
  assert.equal(localStorage.getItem(mod.CHAT_SEND_MODE_KEY), "ctrl-enter");
  assert.equal(notified, 1);
  mod.setChatSendMode("enter");
  assert.equal(notified, 2);
  unsub();
  mod.setChatSendMode("ctrl-enter");
  assert.equal(notified, 2, "unsubscribe should stop notifications");
});

test("shouldSubmitOnKey respects modes and IME composition", () => {
  const key = (over) => ({ key: "Enter", shiftKey: false, ctrlKey: false, metaKey: false, isComposing: false, keyCode: 13, ...over });
  assert.equal(mod.shouldSubmitOnKey(key({}), "enter"), true);
  assert.equal(mod.shouldSubmitOnKey(key({ shiftKey: true }), "enter"), false);
  assert.equal(mod.shouldSubmitOnKey(key({}), "ctrl-enter"), false);
  assert.equal(mod.shouldSubmitOnKey(key({ ctrlKey: true }), "ctrl-enter"), true);
  assert.equal(mod.shouldSubmitOnKey(key({ metaKey: true }), "ctrl-enter"), true);
  assert.equal(mod.shouldSubmitOnKey(key({ isComposing: true }), "enter"), false);
  assert.equal(mod.shouldSubmitOnKey(key({ keyCode: 229 }), "enter"), false);
  assert.equal(mod.shouldSubmitOnKey(key({ isComposing: true, ctrlKey: true }), "ctrl-enter"), false);
  assert.equal(mod.shouldSubmitOnKey(key({ key: "a" }), "enter"), false);
});

test("hint text reflects mode", () => {
  assert.match(mod.chatSendModeHint("enter"), /Enter 发送/);
  assert.match(mod.chatSendModeHint("ctrl-enter"), /Ctrl\+Enter 发送/);
});

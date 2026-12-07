const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {
  createNotificationCenter, createServiceExitReporter, normalizeNotificationSettings,
  notificationSettingsFromStorage, updateNotificationStorage, safeNotificationRoute, shouldNotify,
  formatServiceExitCode, describeServiceExit,
} = require("../electron/notification-center.cjs");

const { notificationToolLabel, notificationText } = require("../electron/notification-presentation.cjs");
for (const code of ["http_headers", "HTTP_HEADERS", "tcp_ports", "nmap_service_scan", "nuclei_scan", "dir_scan", "fscan_scan"]) {
  assert.match(notificationToolLabel(code), /[\u3400-\u9fff]/);
  assert.ok(!notificationToolLabel(code).toLowerCase().includes(code.toLowerCase()));
}
for (const code of ["future_probe", "customScanner", "__proto__", "constructor", ""]) {
  assert.equal(notificationToolLabel(code), "安全检查");
}
assert.equal(notificationText("http_headers · 任务 #4437：本地队列已满"), "HTTP 安全响应头检查 · 任务 #4437：本地队列已满");
assert.equal(notificationText("任务「customScanner」已中断；计划 #5（future-probe）：失败"), "任务「安全检查」已中断；计划 #5（安全检查）：失败");
assert.equal(notificationText("__proto__ · 任务 #5：失败"), "安全检查 · 任务 #5：失败");
assert.equal(notificationText('已跳过 2 个步骤（含受影响的后继步骤）：customScanner、http_headers。'),
  '已跳过 2 个步骤（含受影响的后继步骤）：安全检查、HTTP 安全响应头检查。');
assert.equal(notificationText('customScanner'), '安全检查');
const readableBody = "HTTP 安全响应头检查 · 任务 #4437：结果已保存";
assert.equal(notificationText(notificationText(readableBody)), readableBody);

assert.equal(formatServiceExitCode(4294967295), "-1 / 4294967295（0xFFFFFFFF）");
assert.equal(formatServiceExitCode(-1), "-1 / 4294967295（0xFFFFFFFF）", "signed -1 must keep its hex");
assert.equal(formatServiceExitCode(1), "1（0x00000001）");
assert.equal(formatServiceExitCode(0), "0（0x00000000）");
assert.equal(formatServiceExitCode(null), "未知");
assert.equal(formatServiceExitCode(undefined), "未知");
assert.match(describeServiceExit(4294967295), /错误状态退出（-1）/);
assert.match(describeServiceExit(0xc0000005 >>> 0), /访问冲突/);
assert.match(describeServiceExit(0xc000013a >>> 0), /Ctrl\+C/);
assert.match(describeServiceExit(null), /未取得退出码/);

const defaults = normalizeNotificationSettings();
assert.equal(defaults.enabled, true);
assert.deepEqual(defaults.severities, ["CRITICAL", "HIGH", "MEDIUM"]);
const saved = updateNotificationStorage({ unrelated: "preserved", taskFailureNotifications: false }, {
  enabled: false, severities: [], approvalNotifications: false,
});
assert.equal(saved.unrelated, "preserved");
assert.equal(saved.notificationEnabled, false);
assert.equal(notificationSettingsFromStorage(saved).taskFailureNotifications, false);
assert.deepEqual(notificationSettingsFromStorage(saved).severities, []);
assert.equal(notificationSettingsFromStorage(saved).approvalNotifications, false);
assert.equal(notificationSettingsFromStorage({ taskCompleteNotifications: false }).taskCompleteNotifications, false);

for (const [category, key] of Object.entries({
  workflow: "workflowCompleteNotifications", workflow_skip: "workflowSkipNotifications",
  approval: "approvalNotifications", schedule: "scheduleNotifications", traffic: "trafficNotifications", service: "serviceNotifications",
})) {
  for (const outcome of ["success", "error", "warning"]) {
    assert.equal(shouldNotify({ category, outcome }, defaults), true);
    assert.equal(shouldNotify({ category, outcome }, { ...defaults, [key]: false }), false);
    assert.equal(shouldNotify({ category, outcome }, { ...defaults, enabled: false }), false);
  }
}
assert.equal(shouldNotify({ category: "unknown" }, defaults), false);
assert.equal(shouldNotify({ category: "task", outcome: "success" }, defaults), true);
const findingsOnly = { ...defaults, taskCompleteNotifications: false };
assert.equal(shouldNotify({ category: "task", outcome: "success", severities: ["HIGH"] }, findingsOnly), true);
assert.equal(shouldNotify({ category: "task", outcome: "success", severities: ["LOW"] }, findingsOnly), false);
assert.equal(shouldNotify({ category: "task", outcome: "success", severities: ["HIGH"] }, { ...findingsOnly, findingNotifications: false }), false);
assert.equal(shouldNotify({ category: "task", outcome: "success", severities: ["HIGH"] }, { ...findingsOnly, severities: [] }), false);
for (const outcome of ["error", "warning"]) {
  assert.equal(shouldNotify({ category: "task", outcome }, findingsOnly), true);
  assert.equal(shouldNotify({ category: "task", outcome }, { ...defaults, taskFailureNotifications: false }), false);
}
for (const route of ["/tasks", "/tasks?taskId=12", "/workflow#run", "/projects/12", "/traffic", "/settings"]) assert.equal(safeNotificationRoute(route), route);
for (const route of ["https://evil.test/tasks", "//evil.test/tasks", "/projects/0", "/tasks/../settings", "/%74asks", "/tasks\\evil", "/tasks\n", "javascript:alert(1)"]) assert.equal(safeNotificationRoute(route), "");

assert.equal(notificationSettingsFromStorage({taskCompleteNotifications:false}).findingNotifications, false);
assert.equal(shouldNotify({category:"task",outcome:"error",severities:["HIGH"]}, {...defaults,taskFailureNotifications:false}), true);
assert.equal(shouldNotify({category:"workflow",outcome:"warning",severities:["HIGH"]}, {...defaults,workflowCompleteNotifications:false}), true);
const instances = [];
let supported = true;
class MockNotification extends EventEmitter {
  static isSupported() { return supported; }
  constructor(options) { super(); this.options = options; instances.push(this); }
  show() { this.shown = true; }
}
const calls = [];
const window = {
  isDestroyed: () => false, isMinimized: () => true,
  restore: () => calls.push("restore"), show: () => calls.push("show"), focus: () => calls.push("focus"),
  webContents: { isDestroyed: () => false, send: (...args) => calls.push(args) },
};
let preferences = defaults;
const center = createNotificationCenter({ Notification: MockNotification, getSettings: () => preferences, getWindow: () => window, maxKeys: 2 });
const notice = { eventKey: "task:1:success", category: "task", outcome: "success", route: "/tasks?taskId=1", title: "任务完成" };
assert.deepEqual(center.show(notice), { delivered: true });
assert.deepEqual(calls, [], "showing a notification must not steal focus");
assert.equal(center.show(notice).reason, "duplicate");
assert.equal(instances.length, 1);
instances[0].emit("click");
assert.deepEqual(calls, ["restore", "show", "focus", ["toolbox:notification-click", "/tasks?taskId=1"]]);
calls.length = 0;
center.show({ ...notice, eventKey: "bad-route", route: "https://evil.test" });
instances.at(-1).emit("click");
assert.deepEqual(calls, ["restore", "show", "focus"], "external routes must never be sent to the renderer");
preferences = { ...defaults, enabled: false };
assert.equal(center.show({ ...notice, eventKey: "disabled" }).reason, "disabled");
preferences = defaults;
supported = false;
assert.equal(center.show({ ...notice, eventKey: "retry" }).reason, "unsupported");
supported = true;
assert.equal(center.show({ ...notice, eventKey: "retry" }).delivered, true);
assert.equal(center.show(notice).delivered, true, "bounded cache evicts the oldest key");
instances.at(-1).emit("failed");
assert.equal(center.show(notice).delivered, true, "native delivery failure must allow a retry");

// Direct IPC from an older renderer must be safe even without frontend formatting.
const legacyCalls = [], legacyInstances = [];
class LegacyNotification extends MockNotification {
  constructor(options) { super(options); legacyInstances.push(this); }
}
const legacyCenter = createNotificationCenter({ Notification: LegacyNotification, getSettings: () => defaults, getWindow: () => ({
  ...window, webContents:{...window.webContents,send:(...args)=>legacyCalls.push(args)},
}) });
const legacy = {...notice,eventKey:'task:4437:http_headers:REJECTED',outcome:'error',
  title:'future_probe 执行失败',body:'http_headers · 任务 #4437：本地队列已满',route:'/tasks?taskId=4437&tool=http_headers'};
assert.equal(legacyCenter.show(legacy).delivered, true);
assert.equal(legacyInstances[0].options.title, '安全检查 执行失败');
assert.equal(legacyInstances[0].options.body, 'HTTP 安全响应头检查 · 任务 #4437：本地队列已满');
assert.equal(legacyCenter.show(legacy).reason, 'duplicate', 'presentation must not change deduplication keys');
legacyInstances[0].emit('click');
assert.deepEqual(legacyCalls, [['toolbox:notification-click',legacy.route]], 'route must retain private tool protocol fields');
assert.match(legacy.body, /^http_headers/, 'the raw cached payload is not mutated');
legacyCenter.show({...legacy,eventKey:'task:4438:customScanner:FAILED',body:'customScanner · 任务 #4438：执行失败'});
assert.equal(legacyInstances[1].options.body, '安全检查 · 任务 #4438：执行失败');

let quitting = false;
const serviceNotices = [];
const exited = [];
const reporter = createServiceExitReporter({ isQuitting: () => quitting, notify: value => serviceNotices.push(value) });
function child(service, lifecycleId) {
  const process = new EventEmitter();
  reporter.watch(process, { service, lifecycleId, label: service, onUnexpectedExit: code => exited.push(code) });
  return process;
}
const oldAi = child("ai", "old");
reporter.markStopped(oldAi);
const newAi = child("ai", "new");
oldAi.emit("exit", 0);
assert.equal(serviceNotices.length, 0, "late exit of the old process during restart is intentional");
newAi.emit("exit", 1);
assert.equal(serviceNotices.length, 1);
assert.match(serviceNotices[0].body, /退出码：1（0x00000001）/, "service exit body must show the signed code and hex");
assert.match(serviceNotices[0].body, /\n/, "service exit body must be multi-line");
const bodyLines = serviceNotices[0].body.split("\n");
assert.equal(bodyLines.length, 3, "body is one fact per line");
assert.match(bodyLines[0], /已停止/);
assert.match(bodyLines[1], /^退出码：/);
assert.match(bodyLines[2], /^可能原因：/);
child("java", "unsigned").emit("exit", 4294967295);
assert.match(serviceNotices.at(-1).body, /退出码：-1 \/ 4294967295（0xFFFFFFFF）/, "0xFFFFFFFF must not be shown as a bare 10-digit number");
assert.equal(serviceNotices[0].eventKey, "service:ai:new:exit");
assert.equal(serviceNotices[0].category, "service");
assert.equal(serviceNotices[0].route, "/settings");
const java = child("java", "next");
reporter.markStopped(java);
java.emit("exit", 143);
quitting = true;
child("ai", "quit").emit("exit", 0);
assert.equal(serviceNotices.length, 2, "expected exits: ai/new and java/unsigned; intentional stops stay silent");
assert.deepEqual(serviceNotices.map(item => item.eventKey), ["service:ai:new:exit", "service:java:unsigned:exit"]);
assert.deepEqual(exited, [1, 4294967295], "intentional stop must suppress legacy renderer exit alerts too");

// Execute the real preload bridge and verify listener cleanup and IPC argument isolation.
let bridge;
const ipc = new EventEmitter();
ipc.invoke = (...args) => Promise.resolve(args);
vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../electron/preload.cjs"), "utf8"), {
  require: name => {
    assert.equal(name, "electron");
    return { contextBridge: { exposeInMainWorld: (_name, value) => { bridge = value; } }, ipcRenderer: ipc };
  },
  process: { argv: [], platform: "win32" },
});
const receivedRoutes = [];
const unsubscribe = bridge.onNotificationClick(route => receivedRoutes.push(route));
ipc.emit("toolbox:notification-click", { sender: "private" }, "/tasks");
unsubscribe();
ipc.emit("toolbox:notification-click", {}, "/settings");
assert.deepEqual(receivedRoutes, ["/tasks"]);
let receivedSettings;
const unsubscribeSettings = bridge.onNotificationSettingsChanged(settings => { receivedSettings = settings; });
ipc.emit("toolbox:notification-settings-changed", {}, defaults);
assert.equal(receivedSettings, defaults);
unsubscribeSettings();
assert.equal(ipc.listenerCount("toolbox:notification-settings-changed"), 0);
console.log("Notification center: settings, filters, deduplication, focus, routes, service lifecycle and preload checks passed.");

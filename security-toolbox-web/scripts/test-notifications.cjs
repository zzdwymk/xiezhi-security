const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ts = require('typescript');
const base = path.join(__dirname, '../src/utils');
function harness() {
  const storage = new Map(), timers = new Map(), modules = new Map();
  const shown = [], native = [], navigated = [], browser = [], settings = {};
  let hidden = false, current = true, timerId = 0, permissionRequests = 0;
  class BrowserNotification {
    static permission = 'granted';
    static requestPermission() { permissionRequests++; return Promise.resolve('granted'); }
    constructor(title, payload) { this.title = title; this.payload = payload; browser.push(this); }
    close() {}
  }
  const window = { dispatchEvent() {}, focus() {}, Notification: BrowserNotification };
  const context = vm.createContext({ window, document: { get hidden() { return hidden; }, hasFocus: () => !hidden },
    Notification: BrowserNotification, URL, Event, AbortController, console,
    localStorage: { getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value) },
    setTimeout: fn => { const id = ++timerId; timers.set(id, fn); return id; }, clearTimeout: id => timers.delete(id),
  });
  function load(name) {
    if (name === './errorMessage') return { toErrorMessage: (value, fallback) => value || fallback };
    if (modules.has(name)) return modules.get(name).exports;
    const module = { exports: {} }; modules.set(name, module);
    const source = path.join(base, name.replace('./', '') + '.ts');
    const code = ts.transpileModule(fs.readFileSync(source, 'utf8'), { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 } }).outputText;
    vm.runInContext(`(function(module,exports,require){${code}\n})`, context, {filename: source})(module, module.exports, load);
    return module.exports;
  }
  const utils = load('./notifications');
  const delivery = load('./notificationDelivery').createNotificationDelivery({
    present: (notice, open) => shown.push({ notice, open }), navigate: route => navigated.push(route), isCurrent: () => current,
  });
  function desktop(response = { delivered: true }) {
    window.toolboxDesktop = { getNotificationSettings: async () => utils.normalizeNotificationPreferences(settings),
      saveNotificationSettings: async value => { Object.assign(settings, value); return settings; },
      showTaskNotification: async value => { native.push(value); if (response instanceof Error) throw response; return response; },
    };
  }
  return { utils, delivery, desktop, settings, shown, native, navigated, browser, storage, timers, window, load,
    background: () => hidden = true, expire: () => current = false, permissionRequests: () => permissionRequests };
}
const notice = (id, extra = {}) => ({ id, eventKey: 'task:' + id, category: 'task', outcome: 'success', title: '任务完成', body: '结果已保存', route: '/tasks?taskId=' + id, severities: [], ...extra });
let passed = 0;
async function test(name, run) { await run(); console.log('PASS ' + name); passed++; }
(async () => {
  await test('notification tool labels never use the AI raw-code fallback', () => {
    const h = harness();
    for (const code of ['http_headers', 'HTTP_HEADERS', 'tcp_ports', 'nmap_service_scan', 'dir_scan', 'nuclei_scan', 'fscan_scan', 'retrieve_project_context', 'zap_fuzz']) {
      const label = h.utils.notificationToolLabel(code);
      assert.match(label, /[\u3400-\u9fff]/);
      assert.ok(!label.toLowerCase().includes(code.toLowerCase()));
    }
    for (const code of ['new_scanner', 'customScanner', '__proto__', '', 'unknown']) {
      assert.equal(h.utils.notificationToolLabel(code), '安全检查');
    }
  });
  await test('legacy server and cached text is localized without changing identity, routing or source', () => {
    const h = harness();
    const original = notice(4437, {eventKey:'task:4437:http_headers:REJECTED',outcome:'error',
      title:'http_headers 任务未能进入执行队列',body:'http_headers · 任务 #4437：本地队列已满；future_probe 不可用',
      route:'/tasks?taskId=4437&tool=http_headers'});
    const [readable] = h.utils.prepareNotifications([original], h.utils.normalizeNotificationPreferences());
    assert.equal(readable.title, 'HTTP 安全响应头检查 任务未能进入执行队列');
    assert.equal(readable.body, 'HTTP 安全响应头检查 · 任务 #4437：本地队列已满；安全检查 不可用');
    assert.equal(readable.eventKey, original.eventKey);
    assert.equal(readable.route, original.route);
    assert.equal(readable.outcome, original.outcome);
    assert.equal(readable.id, original.id);
    assert.match(original.body, /^http_headers/, 'sanitizing must not mutate shared or cached source objects');
    for (const text of ['customScanner · 任务 #5：失败', '任务「customScanner」已中断', '计划 #6（future-probe）：失败']) {
      assert.match(h.utils.notificationText(text), /安全检查/);
      assert.doesNotMatch(h.utils.notificationText(text), /customScanner|future-probe/);
    }
    assert.equal(h.utils.notificationText('HTTP 安全响应头检查 · 任务 #1：结果已保存'), 'HTTP 安全响应头检查 · 任务 #1：结果已保存');
  });
  await test('all delivery channels sanitize old tool codes while keeping duplicate keys', async () => {
    for (const mode of ['foreground', 'desktop', 'browser']) {
      const h = harness();
      if (mode !== 'foreground') h.background();
      if (mode === 'desktop') h.desktop();
      const source = notice(4437, {eventKey:'task:4437:http_headers:REJECTED',outcome:'error',
        title:'future_probe 执行失败',body:'http_headers · 任务 #4437：本地队列已满',route:'/tasks?taskId=4437'});
      await h.delivery([source]);
      await h.delivery([source]);
      const delivered = mode === 'foreground' ? h.shown[0].notice : mode === 'desktop' ? h.native[0] : h.browser[0];
      const body = mode === 'browser' ? delivered.payload.body : delivered.body;
      assert.doesNotMatch(delivered.title + body, /http_headers|future_probe/);
      assert.match(body, /HTTP 安全响应头检查/);
      assert.equal((mode === 'foreground' ? h.shown : mode === 'desktop' ? h.native : h.browser).length, 1);
      assert.equal(mode === 'browser' ? delivered.payload.tag : delivered.eventKey, source.eventKey);
    }
  });
  await test('local workflow skip notices sanitize unknown tools before dispatch', async () => {
    const h = harness(), dispatched = [];
    h.utils.setNotificationDispatcher(async value => dispatched.push(value));
    await h.utils.notifyWorkflowSkipped({count:4,labels:['http_headers','nmap_service_scan','future_probe','customScanner']});
    assert.equal(dispatched.length, 1);
    assert.match(dispatched[0].body, /HTTP 安全响应头检查/);
    assert.match(dispatched[0].body, /Nmap 服务识别/);
    assert.match(dispatched[0].body, /安全检查/);
    assert.doesNotMatch(dispatched[0].body, /http_headers|nmap_service_scan|future_probe|customScanner/);
    assert.equal(h.utils.notificationText('已跳过 2 个步骤（含受影响的后继步骤）：customScanner、http_headers。'),
      '已跳过 2 个步骤（含受影响的后继步骤）：安全检查、HTTP 安全响应头检查。');
    assert.equal(dispatched[0].route, '/workflow');
    assert.match(dispatched[0].eventKey, /^workflow-skip:/);
  });
  await test('aggregated legacy notices retain batch identities and filter before grouping', () => {
    const h = harness(), sources = Array.from({length:4}, (_, i) => notice(i + 1, {
      eventKey:`task:${i + 1}:http_headers:SUCCESS`,title:'http_headers 已完成',body:'http_headers · 任务 #1：结果已保存'}));
    const preferences = h.utils.normalizeNotificationPreferences();
    const [batch] = h.utils.prepareNotifications(sources, preferences);
    assert.equal(batch.eventKey, `batch:${sources[0].eventKey}:${sources[3].eventKey}`);
    assert.equal(batch.route, '/tasks');
    assert.doesNotMatch(batch.title + batch.body, /http_headers/);
    assert.equal(h.utils.prepareNotifications(sources, {...preferences,taskCompleteNotifications:false}).length, 0);
  });
  await test('expired session notification clicks never navigate', async () => {
    const foreground = harness();
    await foreground.delivery([notice(900)]);
    foreground.expire();
    foreground.shown[0].open();
    assert.equal(foreground.navigated.length, 0);
    const background = harness();
    background.background();
    await background.delivery([notice(901)]);
    background.expire();
    background.browser[0].onclick();
    assert.equal(background.navigated.length, 0);
  });
  await test('master switch and independent categories, including findings-only mode', () => {
    const h = harness(), prefs = h.utils.normalizeNotificationPreferences({ taskCompleteNotifications: false });
    assert.equal(h.utils.shouldNotify(notice(1), prefs), false);
    assert.equal(h.utils.shouldNotify(notice(1, {severities:['HIGH']}), prefs), true);
    assert.equal(h.utils.shouldNotify(notice(1, {severities:['LOW']}), prefs), false);
    assert.equal(h.utils.shouldNotify(notice(1, {outcome:'error'}), prefs), true);
    for (const [category, flag] of Object.entries({workflow:'workflowCompleteNotifications', workflow_skip:'workflowSkipNotifications', approval:'approvalNotifications', schedule:'scheduleNotifications', traffic:'trafficNotifications', service:'serviceNotifications'})) {
      assert.equal(h.utils.shouldNotify(notice(1, {category}), {...prefs,[flag]:false}), false);
      assert.equal(h.utils.shouldNotify(notice(1, {category}), {...prefs,enabled:false}), false);
    }
  });
  await test('saved high-risk partial results still notify when completion and failure alerts are off', async () => {
    const h = harness(); h.desktop();
    Object.assign(h.settings, {taskCompleteNotifications:false,taskFailureNotifications:false,workflowCompleteNotifications:false});
    await h.delivery([notice(1,{outcome:'error',severities:['HIGH']}), notice(2,{category:'workflow',severities:['HIGH']})]);
    assert.equal(h.shown.length,2); assert.match(h.shown[0].notice.body,/高危/);
  });
  await test('empty severity selection and independent browser preferences survive reload', async () => {
    const h = harness(); await h.utils.saveNotificationPreferences({severities:[], taskFailureNotifications:false});
    const saved = await h.utils.loadNotificationPreferences();
    assert.equal(saved.severities.length, 0); assert.equal(saved.taskFailureNotifications, false);
    assert.equal(saved.approvalNotifications, true);
  });
  await test('simultaneous duplicate deliveries show once without native foreground popup', async () => {
    const h = harness(); h.desktop(); await Promise.all([h.delivery([notice(1)]), h.delivery([notice(1)])]);
    assert.equal(h.shown.length, 1); assert.equal(h.native.length, 0); h.shown[0].open();
    assert.equal(h.navigated[0], '/tasks?taskId=1');
  });
  await test('background uses native once and unsupported native falls back in app', async () => {
    const h = harness(); h.desktop(); h.background(); await h.delivery([notice(1)]);
    assert.equal(h.native.length, 1); assert.equal(h.shown.length, 0);
    const fallback = harness(); fallback.desktop({delivered:false,reason:'unsupported'}); fallback.background();
    await fallback.delivery([notice(1)]); assert.equal(fallback.shown.length, 1);
  });
  await test('native disabled or duplicate response does not bypass policy with a toast', async () => {
    for (const reason of ['disabled', 'duplicate']) {
      const h = harness(); h.desktop({delivered:false,reason}); h.background(); await h.delivery([notice(1)]);
      assert.equal(h.shown.length, 0);
    }
  });
  await test('browser notification navigates only internal routes and never asks permission automatically', async () => {
    const h = harness(); h.background(); await h.delivery([notice(1)]);
    assert.equal(h.browser.length, 1); h.browser[0].onclick(); assert.equal(h.navigated[0], '/tasks?taskId=1');
    assert.equal(h.permissionRequests(), 0);
    for (const route of ['https://evil.example/', '//evil.example/tasks', '/tasks\\evil', '/login', 'javascript:alert(1)']) {
      assert.equal(h.utils.notificationRoute(route), undefined);
    }
  });
  await test('large completion batches aggregate after category filtering, exceptions stay actionable', async () => {
    const h = harness(); h.desktop();
    await h.delivery([...Array.from({length:6},(_,i)=>notice(i)),notice(7,{category:'approval',outcome:'warning'})]);
    assert.equal(h.shown.length, 2); assert.match(h.shown[0].notice.title,/6/); assert.equal(h.shown[0].notice.route,'/tasks');
    assert.equal(h.shown[1].notice.category,'approval');
  });
  await test('late preference response after logout cannot show previous user events', async () => {
    const h = harness(); let release;
    h.window.toolboxDesktop = {getNotificationSettings: () => new Promise(resolve => release = resolve)};
    const pending = h.delivery([notice(1)]); h.expire(); release({}); await pending;
    assert.equal(h.shown.length,0);
  });
  await test('a failed notification bridge cannot reject workflow submission', async () => {
    const h=harness(); h.utils.setNotificationDispatcher(async()=>{throw Error('bridge unavailable');});
    await h.utils.notifyWorkflowSkipped({count:2,labels:['A','B']});
  });
  await test('feed retains cursor across network errors and does not advance before delivery', async () => {
    const h = harness(), requests = [], saved = []; let fail = true, release;
    const feed = h.load('./notificationFeed').startNotificationFeed({
      readCursor:()=>9, saveCursor:c=>saved.push(c),
      fetchPage:async after=>{requests.push(after); if(fail) throw Error('offline'); return {items:[notice(10)],cursor:10};},
      deliver:()=>new Promise(resolve=>release=resolve),
    });
    await feed.poll(); assert.equal(saved.length,0); fail=false;
    const pending=feed.poll(); await new Promise(setImmediate); assert.equal(saved.length,0);
    release(); await pending; assert.equal(saved[0],10); assert.equal(requests.join(','),'9,9'); feed.stop();
    assert.equal(h.timers.size,0);
  });
  await test('stopped feed ignores delayed response, cancels request, and cannot restart', async () => {
    const h=harness(); let release, signal; const delivered=[],saved=[];
    const feed=h.load('./notificationFeed').startNotificationFeed({readCursor:()=>undefined, saveCursor:c=>saved.push(c),
      fetchPage:(_,s)=>{signal=s;return new Promise(resolve=>release=resolve);},deliver:async items=>delivered.push(...items)});
    const pending=feed.poll(); feed.stop(); assert.equal(signal.aborted,true); release({items:[notice(1)],cursor:1}); await pending; await feed.poll();
    assert.equal(delivered.length,0); assert.equal(saved.length,0); assert.equal(h.timers.size,0);
  });
  console.log(`${passed} unified notification behavior checks passed.`);
})().catch(error=>{ console.error(error); process.exitCode=1; });


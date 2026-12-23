// Real Vue + Element Plus + API client in a headless, fully intercepted fixture.
// No live server, user desktop, target, scanner, or approval API is contacted.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');

const root = path.resolve(__dirname, '..');
const output = path.join(root, '.run/ai-approval-preview');
const origin = 'http://127.0.0.1:15399';
const entryId = 'virtual:ai-approval-preview-fixture';
const token = 'approval-preview-fixture-token';
const errors = [];
const failures = [];
const results = [];
let browser;

const entry = `
import {createApp,h,reactive} from 'vue';
import ElementPlus from 'element-plus';
import 'element-plus/dist/index.css';
import '/src/unified-theme.css';
import Dialog from '/src/components/AiApprovalDialog.vue';

const params = new URLSearchParams(location.search);
if(params.get('storage') === 'persistent') localStorage.setItem('security_toolbox_token', '${token}');
else sessionStorage.setItem('security_toolbox_session_token', '${token}');
const state = reactive({
  visible:true,busy:false,targetName:'192.168.154.232',targetValue:'192.168.154.232',decisions:[],
  message:{id:'preview-message',role:'assistant',content:'请审核',status:'completed',approvalId:948,
    approvalStatus:'REQUIRED',taskIds:[],steps:[{id:'preview-step',toolCode:'nmap_service_scan',
      parameters:{mode:'quick',consumeOpenPorts:true,ports:'1-65535'},risk:'SAFE',requiresApproval:false}],
    createdAt:new Date().toISOString(),updatedAt:new Date().toISOString()}
});
window.fixture = state;
createApp({setup:()=>()=>h(Dialog,{
  visible:state.visible,message:state.message,targetName:state.targetName,targetValue:state.targetValue,
  allowedPorts:'1-65535',busy:state.busy,'onUpdate:visible':value=>state.visible=value,
  onDecide:decision=>state.decisions.push(decision)
})}).use(ElementPlus).mount('#app');
window.fixtureReady = true;
`;

async function test(name, body) {
  try {
    await body();
    results.push({ name, status: 'PASS' });
    console.log('PASS ' + name);
  } catch (error) {
    failures.push(name + ': ' + error.message);
    results.push({ name, status: 'FAIL', error: error.stack });
    console.error('FAIL ' + name + ': ' + error.stack);
    if(errors.length) throw error;
  }
}

(async () => {
  fs.mkdirSync(output, { recursive: true });
  const { build } = await import('vite');
  const vue = (await import('@vitejs/plugin-vue')).default;
  const result = await build({
    configFile:false,root,logLevel:'error',plugins:[vue(),{
      name:'ai-approval-preview-fixture',
      resolveId(id) { if(id === entryId) return '\0' + entryId; },
      load(id) { if(id === '\0' + entryId) return entry; },
    }],
    build:{write:false,target:'esnext',minify:false,cssCodeSplit:false,emptyOutDir:false,
      rollupOptions:{input:entryId,output:{inlineDynamicImports:true,entryFileNames:'fixture.js',assetFileNames:'[name][extname]'}}},
  });
  const assets = new Map();
  for(const bundle of Array.isArray(result) ? result : [result]) for(const item of bundle.output) {
    assets.set('/' + item.fileName, {
      body:item.type === 'chunk' ? item.code : item.source,
      contentType:item.fileName.endsWith('.css') ? 'text/css' : item.fileName.endsWith('.js') ? 'application/javascript' : 'application/octet-stream',
    });
  }
  const html = '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
    + [...assets.keys()].filter(name=>name.endsWith('.css')).map(name=>'<link rel="stylesheet" href="'+name+'">').join('')
    + '<style>html,body{margin:0}*,*::before,*::after{animation:none!important;transition:none!important}</style>'
    + '</head><body><div id="app"></div><script type="module" src="/fixture.js"></script></body></html>';
  browser = await chromium.launch({
    executablePath:process.env.AI_APPROVAL_TEST_BROWSER || 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    headless:true,
  });

  async function usingPage(body, { storage = 'session', respond } = {}) {
    const page = await browser.newPage({ viewport:{width:1100,height:900} });
    page.setDefaultTimeout(5000);
    const requests = [];
    const state = { status:200, command:query=>'nmap -sT -n -Pn -p '+query.get('ports')+' '+query.get('host'), respond };
    page.on('pageerror', error=>errors.push(error.message));
    await page.route('**/*', async route=>{
      const request = route.request();
      const url = new URL(request.url());
      assert.equal(url.origin, origin, 'The fixture must not contact a live server or target');
      if(url.pathname === '/') return route.fulfill({contentType:'text/html',body:html});
      if(url.pathname === '/favicon.ico') return route.fulfill({status:204});
      if(url.pathname.startsWith('/api/')) {
        assert.equal(url.pathname, '/api/tools/nmap/preview', 'Only the read-only preview API is allowed');
        assert.equal(request.method(), 'GET');
        requests.push({query:Object.fromEntries(url.searchParams),headers:request.headers()});
        if(state.respond) return state.respond(route, url, state, page);
        return route.fulfill({status:state.status,contentType:'application/json',body:JSON.stringify({command:state.command(url.searchParams)})});
      }
      const asset = assets.get(url.pathname);
      assert.ok(asset, 'Unexpected fixture asset: ' + url.pathname);
      return route.fulfill(asset);
    });
    try {
      await page.goto(origin + '/?desktop=1&storage=' + storage);
      // A setup-time exception must fail immediately instead of hiding in a timeout.
      await page.waitForFunction(()=>window.fixtureReady);
      const dialog = page.getByRole('dialog').filter({has:page.locator('.ai-approval-dialog')});
      await dialog.waitFor();
      await body({page,dialog,requests,state});
      assert.deepEqual(await page.evaluate(()=>window.fixture.decisions), [], 'Preview tests must not approve or dispatch anything');
    } finally {
      await page.close();
    }
  }

  for(const storage of ['session', 'persistent']) await test('preview uses '+storage+' login and displays only the server command', ()=>usingPage(async({dialog,requests})=>{
    const code = dialog.locator('.approval-command-preview-code');
    await code.getByText('nmap -sT -n -Pn -p 1-65535 192.168.154.232', {exact:true}).waitFor();
    assert.equal(requests.length, 1);
    assert.equal(requests[0].headers.authorization, 'Bearer ' + token);
    assert.deepEqual(requests[0].query, {mode:'quick',ports:'1-65535',host:'192.168.154.232'});
    assert.equal(await dialog.locator('.approval-command-preview-label').innerText(), '命令预览');
    assert.doesNotMatch(await dialog.locator('.approval-command-preview').innerText(), /后端未返回|…|本轮将执行命令/);
    // User explicitly requested that the target display remain untouched.
    assert.equal(await dialog.locator('.approval-target-name').innerText(), '192.168.154.232');
    assert.equal(await dialog.locator('.approval-target-addr').innerText(), '192.168.154.232');
  }, {storage}));

  await test('a pending response shows loading, not a fabricated command or an error', ()=>usingPage(async({page,dialog,requests,state})=>{
    await page.waitForFunction(()=>document.querySelector('.approval-command-preview')?.textContent.includes('正在生成命令预览'));
    assert.equal(await dialog.locator('.approval-command-preview-code').count(), 0);
    assert.doesNotMatch(await dialog.locator('.approval-command-preview').innerText(), /后端未返回|无法|不可用/);
    await page.waitForFunction(()=>window.previewHeld === true);
    state.release();
    await dialog.locator('.approval-command-preview-code').waitFor();
    assert.equal(requests.length, 1);
  }, {respond:async(route,url,state,page)=>{
    await page.evaluate(()=>window.previewHeld = true);
    await new Promise(resolve=>{state.release = resolve;});
    return route.fulfill({contentType:'application/json',body:JSON.stringify({command:'nmap -sT -n -Pn -p 1-65535 '+url.searchParams.get('host')})});
  }}));

  for(const [status, expected] of [[401,/登录已失效/],[403,/没有权限/],[404,/不支持命令预览/],[503,/暂时不可用/]]) {
    await test('HTTP '+status+' shows an actionable error without a placeholder command', ()=>usingPage(async({page,dialog,requests})=>{
      await page.waitForFunction(()=>document.querySelector('.approval-command-preview [role="alert"]'));
      assert.match(await dialog.locator('.approval-command-preview').innerText(), expected);
      assert.equal(await dialog.locator('.approval-command-preview-code').count(), 0);
      assert.equal(await dialog.getByRole('button',{name:'重试',exact:true}).count(), 1);
      assert.equal(requests[0].headers.authorization, 'Bearer ' + token);
      assert.doesNotMatch(await dialog.locator('.approval-command-preview').innerText(), /后端未返回|nmap -sT/);
      if(status === 401) {
        assert.equal(await page.evaluate(()=>sessionStorage.getItem('security_toolbox_session_token')), null);
        assert.match(await page.evaluate(()=>location.hash), /^#\/login\?redirect=/);
      }
    }, {respond:route=>route.fulfill({status,contentType:'application/json',body:'{"message":"fixture error"}'})}));
  }

  for(const body of ['{}', '{"command":"   "}', '<html>not a command</html>']) {
    await test('invalid preview payload is not rendered as a command: '+body, ()=>usingPage(async({page,dialog})=>{
      await page.waitForFunction(()=>document.querySelector('.approval-command-preview [role="alert"]'));
      assert.match(await dialog.locator('.approval-command-preview').innerText(), /命令预览无效/);
      assert.equal(await dialog.locator('.approval-command-preview-code').count(), 0);
    }, {respond:route=>route.fulfill({contentType:'application/json',body})}));
  }

  await test('network failure can retry and replaces the error with a real command', ()=>usingPage(async({page,dialog,requests,state})=>{
    await dialog.getByRole('button',{name:'重试',exact:true}).waitFor();
    assert.match(await dialog.locator('.approval-command-preview').innerText(), /暂时不可用/);
    assert.equal(await dialog.locator('.approval-command-preview-code').count(), 0);
    state.respond = undefined;
    await dialog.getByRole('button',{name:'重试',exact:true}).click();
    await dialog.locator('.approval-command-preview-code').waitFor();
    assert.equal(requests.length, 2);
    assert.equal(await dialog.locator('.approval-command-preview [role="alert"]').count(), 0);
    await page.screenshot({path:path.join(output,'preview-fixed.png'),fullPage:true});
  }, {respond:route=>route.abort('failed')}));

  await test('editing parameters or switching targets never reuses an earlier preview', ()=>usingPage(async({page,dialog,requests})=>{
    await dialog.locator('.approval-command-preview-code').waitFor();
    const ports = dialog.locator('.approval-param-row').filter({hasText:'扫描端口'}).getByRole('textbox');
    await ports.fill('80,443');
    await page.waitForFunction(()=>!document.querySelector('.approval-command-preview-code'));
    await dialog.locator('.approval-command-preview-code').getByText('nmap -sT -n -Pn -p 80,443 192.168.154.232',{exact:true}).waitFor();
    await page.evaluate(()=>window.fixture.targetValue = '192.168.154.233');
    await page.waitForFunction(()=>!document.querySelector('.approval-command-preview-code'));
    await dialog.locator('.approval-command-preview-code').getByText('nmap -sT -n -Pn -p 80,443 192.168.154.233',{exact:true}).waitFor();
    assert.equal(requests.length, 3);
    assert.equal(requests.at(-1).headers.authorization, 'Bearer ' + token);
  }));

  await test('closing and reopening discards a failed preview and fetches again', ()=>usingPage(async({page,dialog,requests,state})=>{
    await dialog.getByRole('button',{name:'重试',exact:true}).waitFor();
    await dialog.getByRole('button',{name:'关闭，继续等待',exact:true}).click();
    await dialog.waitFor({state:'hidden'});
    state.respond = undefined;
    await page.evaluate(()=>window.fixture.visible = true);
    await dialog.locator('.approval-command-preview-code').waitFor();
    assert.equal(requests.length, 2);
  }, {respond:route=>route.abort('failed')}));

  assert.deepEqual(errors, [], 'The real component must mount without setup errors');
  assert.deepEqual(failures, []);
  console.log(results.length + ' AI approval preview browser checks passed.');
})().catch(error=>{
  console.error(error);
  process.exitCode = 1;
}).finally(async()=>{
  if(browser) await browser.close();
  fs.writeFileSync(path.join(output,'results.json'),JSON.stringify({scope:'isolated read-only fixture; target UI unchanged',results,errors},null,2));
});

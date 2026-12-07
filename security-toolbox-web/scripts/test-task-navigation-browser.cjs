// Mount the real project/task pages in an in-memory Vite bundle. Playwright
// serves every asset and API stream from fixtures: no UI server, backend, target,
// scanner, task execution, or approval action is contacted.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');

const root = path.resolve(__dirname, '..');
const output = path.join(root, '.run/task-navigation');
const origin = 'http://xiezhi-task-navigation.test';
const entryId = 'virtual:task-navigation-fixture';
let browser;
const errors = [];
const failures = [];
const entry = `
import {createApp} from 'vue';
import {createPinia} from 'pinia';
import {createRouter,createMemoryHistory,RouterView} from 'vue-router';
import ElementPlus from 'element-plus';
import 'element-plus/dist/index.css';
import '/src/desktop-v2.css';
import '/src/unified-theme.css';
import '/src/fluent-design-2.css';
import '/src/fluent-design-3.css';
import Tasks from '/src/views/Tasks.vue';
import Project from '/src/views/ProjectDetail.vue';
import {endpoints} from '/src/api';
import {useAuthStore} from '/src/stores/auth';

sessionStorage.setItem('security_toolbox_session_token','fixture');
const params = new URL(location.href).searchParams;
window.calls = [];
window.holdIds = new Set((params.get('hold') || '').split(',').filter(Boolean).map(Number));
window.failedIds = new Set();
window.failTaskList = false;
window.includeTaskId = undefined;
window.taskGates = {};
window.releaseTask = id => {
  window.holdIds.delete(id);
  for (const resolve of window.taskGates[id] || []) resolve();
  delete window.taskGates[id];
};
const project = {id:7,name:'任务导航测试项目',status:'ACTIVE',authorizationStatement:'Fixture only',authorizationValidFrom:'2020-01-01T00:00:00',authorizationExpiresAt:'2099-01-01T00:00:00'};
const target = {id:9,name:'测试目标',targetValue:'fixture.invalid',targetType:'domain',allowedPorts:'80',enabled:true};
const task = id => ({id,projectId:7,targetId:9,toolCode:'http_security_check',status:'SUCCESS',progress:100,progressDeterminate:true,createdAt:'2026-11-28T10:00:00Z',resultJson:JSON.stringify({summary:'TASK_RESULT_'+id,data:{marker:'AUTHORITATIVE_'+id},findings:[]})});
// Exactly 1,000 recent records. The selected project task 3992 and older task 77
// are deliberately absent; similar IDs would match the former fuzzy search.
const recentTasks = [task(13992), task(39921), ...Array.from({length:998},(_,i)=>task(6000+i))].map(row=>({...row,projectId:8}));
const respond = {
  projects:()=>[project], project:()=>project, targets:()=>[target],
  projectTargets:()=>[{projectId:7,targetId:9,target}],
  projectSummary:()=>({project,targetCount:1,taskCount:2,vulnerabilityCount:0,retestCount:0,auditCount:0}),
  projectReportSummary:()=>({project,targets:[target],vulnerabilityDiscovery:[task(3992),task(3991)],findings:[],approvals:[],verification:{},approvalAndAudit:{}}),
  tasks:()=>{
    if(window.failTaskList)throw {response:{status:503,data:{message:"列表暂不可用"}}};
    const list=window.includeTaskId?[task(window.includeTaskId),...recentTasks.slice(0,999)]:recentTasks;
    return list.map(row=>({...row}));
  },
  task:async id=>{
    if(window.holdIds.has(id))await new Promise(resolve=>(window.taskGates[id] ||= []).push(resolve));
    if(window.failedIds.has(id))throw {response:{status:400,data:{message:'任务不存在或无权访问'}}};
    return task(id);
  },
  taskControlStatus:()=>({runningTasks:0,pendingTasks:0,maxConcurrentTasks:3,queueCapacity:100,availableConcurrentSlots:3,maxConcurrentTasksPerTarget:1}),
  scanSchedules:()=>Array.from({length:30},(_,i)=>({id:100+i,projectId:7,targetId:9,toolCode:'http_security_check',cronExpression:'0 0 3 * * *',enabled:true,createdAt:'2026-11-28T10:00:00Z'})),
};
const execution = /^(createTask|retryTask|cancelTask|runAgent|runWorkflow|executeWorkflow|startWorkflow|stopWorkflow|preflightWorkflow|saveWorkflowSpec|createScanSchedule|decideProjectApproval|resumeProjectAiApproval|dispatchAi)/;
for(const key of Object.keys(endpoints))endpoints[key]=async(...args)=>{
  window.calls.push([key,...args]);
  if(execution.test(key))throw new Error('Execution is forbidden in this navigation fixture: '+key);
  return {data:respond[key]?await respond[key](...args):[]};
};
const router=createRouter({history:createMemoryHistory(),routes:[{path:'/tasks',component:Tasks},{path:'/projects/:id',component:Project}]});
const app=createApp(RouterView);app.use(createPinia());app.use(router);app.use(ElementPlus);
useAuthStore().user={username:'fixture',role:'ADMIN'};
window.fixtureNavigate=to=>router.push(to);
window.fixtureLocation=()=>router.currentRoute.value.fullPath;
await router.push(params.get('start')||'/tasks');await router.isReady();app.mount('#app');window.fixtureReady=true;
`;

async function test(name, body) {
  try { await body(); console.log('PASS ' + name); }
  catch (error) { failures.push(name + ': ' + error.message); console.error('FAIL ' + name + ': ' + error.stack); }
}
function taskRows(page) { return page.locator('.task-list-table .el-table__body tbody tr'); }
async function assertTask(page, id) {
  await page.waitForFunction(id => {
    const rows = [...document.querySelectorAll('.task-list-table .el-table__body tbody tr')];
    return rows.length === 1 && rows[0].querySelector('td')?.textContent.trim() === String(id);
  }, id);
  assert.equal(await taskRows(page).count(), 1);
  assert.equal((await taskRows(page).first().locator('td').first().innerText()).trim(), String(id));
  assert.match(await page.getByLabel('当前任务筛选', {exact:true}).innerText(), new RegExp('#' + id));
  assert.equal((await page.locator('.tasks-pagination .el-pager .is-active').innerText()).trim(), '1');
}
async function closeDetails(page) {
  const dialog=page.getByRole('dialog',{name:'任务详情',exact:true});
  await dialog.waitFor();
  await dialog.getByRole('button',{name:'关闭',exact:true}).click();
  await dialog.waitFor({state:'hidden'});
}
async function assertNoExecution(page) {
  const calls=await page.evaluate(()=>window.calls);
  assert.deepEqual(calls.filter(([key])=>/^(createTask|retryTask|cancelTask|runAgent|runWorkflow|executeWorkflow|startWorkflow|stopWorkflow|preflightWorkflow|saveWorkflowSpec|createScanSchedule|decideProjectApproval|resumeProjectAiApproval|dispatchAi)/.test(key)),[]);
}
async function refreshTasks(page) {
  await page.locator('.section-head-actions').getByRole('button',{name:'刷新',exact:true}).click();
}

(async()=>{
  fs.mkdirSync(output,{recursive:true});
  const {build}=await import('vite');
  const vue=(await import('@vitejs/plugin-vue')).default;
  const result=await build({configFile:false,root,logLevel:'error',plugins:[vue(),{
    name:'task-navigation-fixture',
    resolveId(id){if(id===entryId)return '\0'+entryId;},
    load(id){if(id==='\0'+entryId)return entry;},
  }],build:{write:false,target:'esnext',minify:false,cssCodeSplit:false,emptyOutDir:false,rollupOptions:{input:entryId,output:{inlineDynamicImports:true,entryFileNames:'fixture.js',assetFileNames:'[name][extname]'}}}});
  const assets=new Map();
  for(const bundle of Array.isArray(result)?result:[result])for(const item of bundle.output)
    assets.set('/'+item.fileName,{body:item.type==='chunk'?item.code:item.source,contentType:item.fileName.endsWith('.css')?'text/css':item.fileName.endsWith('.js')?'application/javascript':'application/octet-stream'});
  const html='<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'+[...assets.keys()].filter(name=>name.endsWith('.css')).map(name=>'<link rel="stylesheet" href="'+name+'">').join('')+'<style>html,body{margin:0}#app{padding:20px}.tasks-page{min-height:700px}*,*::before,*::after{animation:none!important;transition:none!important}</style></head><body><div id="app"></div><script type="module" src="/fixture.js"></script></body></html>';
  browser=await chromium.launch({executablePath:process.env.TASK_NAV_TEST_BROWSER||'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',headless:true});
  async function pageFor(start,hold=[]) {
    const page=await browser.newPage({viewport:{width:1500,height:1100}});
    page.setDefaultTimeout(15000);
    page.on('pageerror',error=>errors.push(error.message));
    await page.route('**/*',async route=>{
      const url=new URL(route.request().url());
      assert.equal(url.origin,origin,'The test must not contact a live server or target');
      if(url.pathname==='/')return route.fulfill({contentType:'text/html',body:html});
      if(url.pathname.startsWith('/api/'))return route.fulfill({contentType:'text/event-stream',body:''});
      if(url.pathname==='/favicon.ico')return route.fulfill({status:204});
      const asset=assets.get(url.pathname);assert.ok(asset,'Unexpected fixture asset: '+url.pathname);
      return route.fulfill(asset);
    });
    await page.goto(origin+'/?start='+encodeURIComponent(start)+'&hold='+hold.join(','));
    await page.waitForFunction(()=>window.fixtureReady);
    return page;
  }
  async function usingPage(start,body,hold=[]) {
    const page=await pageFor(start,hold);
    try { await body(page); await assertNoExecution(page); } finally { await page.close(); }
  }

  await test('project row carries taskId, exactly selects the historical task, and survives refresh',()=>usingPage('/projects/7',async page=>{
    await page.getByRole('tab',{name:'检测任务',exact:true}).click();
    const row=page.locator('.project-table .el-table__body tbody tr').filter({hasText:'3992'});
    await row.getByRole('button',{name:'任务中心',exact:true}).click();
    await page.waitForFunction(()=>window.fixtureLocation()==='/tasks?taskId=3992');
    await page.getByRole('dialog',{name:'任务详情',exact:true}).getByText('TASK_RESULT_3992',{exact:true}).waitFor();
    await closeDetails(page);await assertTask(page,3992);
    await refreshTasks(page);await assertTask(page,3992);
    assert.equal(await page.getByRole('dialog',{name:'任务详情',exact:true}).isVisible(),false);
    await page.screenshot({path:path.join(output,'focused-task.png'),fullPage:true});
    await page.getByRole('button',{name:'清除筛选',exact:true}).click();
    await page.waitForFunction(()=>window.fixtureLocation()==='/tasks');
    await page.waitForFunction(()=>document.querySelectorAll('.task-list-table .el-table__body tbody tr').length===20);
    assert.match(await page.locator('.tasks-pagination').innerText(),/1,?000/);
    assert.equal(await page.getByLabel('当前任务筛选',{exact:true}).count(),0);
  }));

  await test('a new same-page task link resets old search/status and pagination, including equal-size selections',()=>usingPage('/tasks',async page=>{
    await page.locator('.tasks-pagination .el-pager').getByText('3',{exact:true}).click();
    await page.locator('.task-filter-bar > .el-select').first().locator('.el-select__wrapper').click();
    await page.getByRole('option',{name:'失败',exact:true}).click();
    await page.getByLabel('按任务ID或工具搜索',{exact:true}).fill('不存在的工具');
    await page.evaluate(()=>window.fixtureNavigate('/tasks?taskId=3992'));
    await closeDetails(page);await assertTask(page,3992);
    assert.equal(await page.getByLabel('按任务ID或工具搜索',{exact:true}).inputValue(),'');
    assert.equal(await page.getByRole('combobox',{name:'按任务状态筛选',exact:true}).inputValue(),'');
    await page.evaluate(()=>window.fixtureNavigate('/tasks?taskId=77'));
    await closeDetails(page);await assertTask(page,77);
    await page.locator('.task-filter-summary .el-tag__close').click();
    await page.waitForFunction(()=>window.fixtureLocation()==='/tasks');
    assert.match(await page.locator('.tasks-pagination').innerText(),/1,?000/);
  }));

  await test('an in-list task link resets a later page and needs no history fallback',()=>usingPage('/tasks',async page=>{
    await page.locator('.tasks-pagination .el-pager').getByText('3',{exact:true}).click();
    await page.evaluate(()=>window.fixtureNavigate('/tasks?taskId=13992'));
    await page.getByRole('dialog',{name:'任务详情',exact:true}).getByText('TASK_RESULT_13992',{exact:true}).waitFor();
    await closeDetails(page);await assertTask(page,13992);
    assert.equal(await page.evaluate(()=>window.calls.filter(([key,id])=>key==='task'&&id===13992).length),1);
  }));

  await test('closing details before the old task GET finishes does not cancel list focus or reopen the dialog',()=>usingPage('/tasks?taskId=77',async page=>{
    await page.getByRole('dialog',{name:'任务详情',exact:true}).waitFor();
    await page.waitForFunction(()=>(window.taskGates[77]||[]).length>=2);
    await closeDetails(page);
    await page.evaluate(()=>window.releaseTask(77));
    await assertTask(page,77);
    assert.equal(await page.getByRole('dialog',{name:'任务详情',exact:true}).isVisible(),false);
    await refreshTasks(page);await assertTask(page,77);
  },[77]));

  await test('late responses for a previous task never replace the newer selection',()=>usingPage('/tasks?taskId=77',async page=>{
    await page.waitForFunction(()=>(window.taskGates[77]||[]).length>=2);
    await page.evaluate(()=>window.fixtureNavigate('/tasks?taskId=78'));
    await page.waitForFunction(()=>(window.taskGates[78]||[]).length>=2);
    await page.evaluate(()=>window.releaseTask(78));await assertTask(page,78);
    await page.evaluate(()=>window.releaseTask(77));
    await page.getByRole('dialog',{name:'任务详情',exact:true}).getByText('TASK_RESULT_78',{exact:true}).waitFor();
    await closeDetails(page);await assertTask(page,78);
  },[77,78]));

  await test('only task/schedule/notice keys reopen details, and repeated notifications remain compatible',()=>usingPage('/tasks?taskId=77',async page=>{
    await closeDetails(page);await assertTask(page,77);
    const before=await page.evaluate(()=>window.calls.filter(([key])=>key==='task').length);
    await page.evaluate(()=>window.fixtureNavigate('/tasks?taskId=77&q=unrelated'));
    assert.equal(await page.getByRole('dialog',{name:'任务详情',exact:true}).isVisible(),false);
    assert.equal(await page.evaluate(()=>window.calls.filter(([key])=>key==='task').length),before);
    await page.evaluate(()=>window.fixtureNavigate('/tasks?taskId=77&_notice=reopen'));
    await page.getByRole('dialog',{name:'任务详情',exact:true}).getByText('TASK_RESULT_77',{exact:true}).waitFor();
    await closeDetails(page);await assertTask(page,77);
    await page.evaluate(()=>window.fixtureNavigate('/tasks?scheduleId=125'));
    const schedule=page.getByRole('dialog',{name:'定时任务管理',exact:true});
    await schedule.locator('.notification-schedule-row').waitFor();
    assert.match(await schedule.locator('.notification-schedule-row').innerText(),/125/);
    assert.equal((await schedule.locator('.el-pager .is-active').innerText()).trim(),'2');
  }));

  await test('clearing focus invalidates an old GET even after its detail dialog was closed',()=>usingPage('/tasks?taskId=77',async page=>{
    await page.waitForFunction(()=>(window.taskGates[77]||[]).length>=2);
    await closeDetails(page);
    await page.getByRole('button',{name:'清除筛选',exact:true}).click();
    await page.waitForFunction(()=>window.fixtureLocation()==='/tasks');
    await page.evaluate(()=>window.releaseTask(77));
    await page.waitForFunction(()=>document.querySelectorAll('.task-list-table .el-table__body tbody tr').length===20);
    assert.equal(await page.getByLabel('当前任务筛选',{exact:true}).count(),0);
    assert.equal(await page.getByRole('dialog',{name:'任务详情',exact:true}).isVisible(),false);
    assert.match(await page.locator('.tasks-pagination').innerText(),/1,?000/);
  },[77]));

  await test('a failed recent-list request does not hide an authorized focused task',()=>usingPage('/tasks?taskId=77',async page=>{
    await closeDetails(page);await assertTask(page,77);
    const before=await page.evaluate(()=>window.calls.filter(([key,id])=>key==='task'&&id===77).length);
    await page.evaluate(()=>{window.failTaskList=true;});
    await refreshTasks(page);
    await page.waitForFunction(before=>window.calls.filter(([key,id])=>key==='task'&&id===77).length>before,before);
    await assertTask(page,77);
  }));

  await test('restoring the task to the recent list clears a previous focused-read error',()=>usingPage('/tasks?taskId=77',async page=>{
    await closeDetails(page);await assertTask(page,77);
    await page.evaluate(()=>{window.failedIds.add(77);});
    await refreshTasks(page);await page.getByText('没有符合筛选条件的任务',{exact:true}).waitFor();
    await page.evaluate(()=>{window.failedIds.delete(77);window.includeTaskId=77;});
    await refreshTasks(page);await assertTask(page,77);
    await page.getByLabel('按任务ID或工具搜索',{exact:true}).fill('不会匹配任何工具');
    await page.getByText('请调整筛选条件，或清除任务定位后查看其他任务。',{exact:true}).waitFor();
  }));

  await test('invalid task IDs do not apply a hidden filter or fetch arbitrary details',()=>usingPage('/tasks',async page=>{
    await page.waitForFunction(()=>window.calls.some(([key])=>key==='tasks'));
    for(const query of ['abc','0','-1','1.5','1e3','9007199254740992','7&taskId=8']) {
      await page.evaluate(query=>window.fixtureNavigate('/tasks?taskId='+query),query);
      assert.equal(await page.getByLabel('当前任务筛选',{exact:true}).count(),0);
      assert.equal(await page.getByRole('dialog',{name:'任务详情',exact:true}).count(),0);
    }
    assert.equal(await page.evaluate(()=>window.calls.filter(([key])=>key==='task').length),0);
  }));

  await test('a current authorization failure removes the old-task fallback instead of showing stale data',()=>usingPage('/tasks?taskId=77',async page=>{
    await closeDetails(page);await assertTask(page,77);
    await page.evaluate(()=>window.failedIds.add(77));
    await refreshTasks(page);
    await page.getByText('没有符合筛选条件的任务',{exact:true}).waitFor();
    assert.equal(await taskRows(page).count(),0);
    await page.evaluate(()=>{window.failedIds.add(404);return window.fixtureNavigate('/tasks?taskId=404');});
    await page.getByRole('dialog',{name:'任务详情',exact:true}).waitFor();
    // A denied ID must never be represented by an authorized placeholder row.
    await closeDetails(page);
    await refreshTasks(page);
    await page.getByText('没有符合筛选条件的任务',{exact:true}).waitFor();
    assert.equal(await taskRows(page).count(),0);
  }));

  assert.deepEqual(errors,[],'No Vue/browser errors');
  if(failures.length)throw new Error(failures.join('\n'));
  console.log('PASS: task links, exact IDs, 1000-row history fallback, pagination, clearing, races, permissions, notifications; no live operations.');
})().catch(error=>{console.error(error);process.exitCode=1;}).finally(async()=>{await browser?.close();});

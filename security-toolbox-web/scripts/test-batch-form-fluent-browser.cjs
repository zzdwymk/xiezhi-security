// Serverless regression: render the actual batch dialog template with real
// Element Plus controls, production theme layers, and browser measurements.
// HTTP assets are intercepted by Playwright; no backend or UI server is started.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { parse, compileStyle } = require("@vue/compiler-sfc");
const { chromium } = require("playwright-core");

const root = path.resolve(__dirname, "..");
const captureOnly = process.argv.includes("--capture-only");
const snapshots = path.join(root, ".run", "fluent-batch-form");
const origin = "http://xiezhi-batch-form.test";
const source = fs.readFileSync(path.join(root, "src/views/ProjectDetail.vue"), "utf8");
const { descriptor, errors: parseErrors } = parse(source);
assert.deepEqual(parseErrors, []);
const optionsMatch = descriptor.scriptSetup.content.match(/const BATCH_TOOL_OPTIONS = (\[[\s\S]*?\]);/);
assert.ok(optionsMatch, "the real batch tool options must exist");
const options = JSON.parse(JSON.stringify(vm.runInNewContext(optionsMatch[1])));
assert.deepEqual(options, [
  { value: "tcp_ports", label: "端口探测" },
  { value: "nmap_service_scan", label: "服务识别" },
  { value: "dir_scan", label: "目录扫描" },
  { value: "http_headers", label: "响应头检查" },
  { value: "nuclei_scan", label: "漏洞扫描" },
  { value: "fscan_scan", label: "综合扫描" },
]);
const dialogMatch = descriptor.template.content.match(/<el-dialog\s+v-model="batchTaskVisible"[\s\S]*?<\/el-dialog>/);
assert.ok(dialogMatch, "the real batch dialog template must exist");
const dialogTemplate = dialogMatch[0]
  .replace('label-position="left"', ':label-position="fixtureLabelPosition"')
  .replace('label-width="88px"', 'label-width="88px" :size="fixtureSize"')
  .replace('label="参数"', 'label="参数" :label-position="fixtureItemLabelPosition"')
  .replace('v-model="batchTaskForm.scope"', 'v-model="batchTaskForm.scope" :disabled="fixtureDisabled"')
  .replace('class="app-dialog"', 'class="app-dialog" :append-to-body="fixtureAppendToBody"');
const componentCss = descriptor.styles.map(style => {
  const compiled = compileStyle({ source: style.content, filename: "ProjectDetail.vue", id: "data-v-batch-fixture", scoped: style.scoped });
  assert.deepEqual(compiled.errors, []);
  return compiled.code;
}).join("\n");

const themeFiles = ["desktop-v2.css", "unified-theme.css", "fluent-design-2.css", "fluent-design-3.css", "code-block.css", "motion.css"];
const assets = new Map([
  ["/vue.js", path.join(root, "node_modules/vue/dist/vue.global.prod.js")],
  ["/element.js", path.join(root, "node_modules/element-plus/dist/index.full.min.js")],
  ["/element.css", path.join(root, "node_modules/element-plus/dist/index.css")],
  ["/electron/desktop-chrome.css", path.join(root, "electron/desktop-chrome.css")],
  ...themeFiles.map(name => [`/src/${name}`, path.join(root, "src", name)]),
]);
const html = `<!doctype html><html><head><meta charset="utf-8">
<link rel="stylesheet" href="/element.css">
${themeFiles.map(name => `<link rel="stylesheet" href="/src/${name}">`).join("\n")}
<link rel="stylesheet" href="/project-detail.css">
<style>html,body{margin:0;min-height:100%;}body{background:var(--app-solid-chrome);}
*,*::before,*::after{animation:none!important;transition:none!important;}</style>
</head><body><div id="app"></div><script src="/vue.js"></script><script src="/element.js"></script><script>
const {createApp,ref,reactive} = Vue;
const Root = {
  __scopeId: 'data-v-batch-fixture',
  setup() {
    const batchTaskForm = reactive({toolCode:'http_headers',parametersText:'',scope:'all',targetIds:[]});
    const fixtureLabelPosition = ref('left'), fixtureSize = ref('default');
    const fixtureItemLabelPosition = ref(), fixtureDisabled = ref(false), fixtureAppendToBody = ref(false);
    window.fixture = {form:batchTaskForm,labelPosition:fixtureLabelPosition,size:fixtureSize,itemLabelPosition:fixtureItemLabelPosition,disabled:fixtureDisabled,appendToBody:fixtureAppendToBody};
    return {batchTaskForm,fixtureLabelPosition,fixtureSize,fixtureItemLabelPosition,fixtureDisabled,fixtureAppendToBody,
      batchTaskVisible:ref(true),batchTaskSubmitting:ref(false),batchTaskResult:ref(),
      BATCH_TOOL_OPTIONS:${JSON.stringify(options)},
      linkedTargets:[{id:1,name:'测试目标 A'},{id:2,name:'测试目标 B'}],
      resetBatchTaskResult(){},submitBatchTask(){},fixtureCheckbox:ref(true)};
  },
  template:${JSON.stringify(`<div class="desktop-v2-app-frame"><div class="desktop-v2-shell"><div class="desktop-v2-content">${dialogTemplate}</div><el-checkbox v-model="fixtureCheckbox">复选框回归</el-checkbox></div></div>`)}
};
createApp(Root).use(ElementPlus).mount('#app');
</script></body></html>`;

async function measurement(page) {
  return page.evaluate(() => {
    const dialog = document.querySelector('.app-dialog.el-dialog');
    const rect = element => element.getBoundingClientRect();
    const textCenter = element => {
      const range = document.createRange();
      range.selectNodeContents(element);
      const box = range.getBoundingClientRect();
      return box.top + box.height / 2;
    };
    const fields = [...dialog.querySelectorAll('.el-form-item')].map(item => {
      const label = item.querySelector('.el-form-item__label');
      const textarea = item.querySelector('.el-textarea__inner');
      const control = textarea || item.querySelector('.el-select__wrapper, .el-radio-group');
      const box = rect(control);
      const css = getComputedStyle(control);
      const targetCenter = textarea
        ? box.top + parseFloat(css.borderTopWidth) + parseFloat(css.paddingTop) + parseFloat(css.lineHeight) / 2
        : box.top + box.height / 2;
      return {label:label.textContent.trim(),delta:textCenter(label)-targetCenter,controlLeft:box.left,
        labelHeight:rect(label).height,labelMarginBottom:getComputedStyle(label).marginBottom,
        topGap:rect(item.querySelector('.el-form-item__content')).top-rect(label).bottom};
    });
    const radios = [...dialog.querySelectorAll('.el-radio')].map(radio => {
      const inner = radio.querySelector('.el-radio__inner');
      const css = getComputedStyle(inner), dot = getComputedStyle(inner, '::after');
      return {checked:radio.querySelector('input').checked,disabled:radio.querySelector('input').disabled,
        width:rect(inner).width,radius:parseFloat(css.borderRadius),background:css.backgroundColor,
        border:css.borderColor,color:css.color,dotColor:dot.backgroundColor,
        dotSize:parseFloat(dot.width),dotScale:new DOMMatrix(dot.transform).a,
        labelColor:getComputedStyle(radio.querySelector('.el-radio__label')).color,
        outline:getComputedStyle(radio).outlineStyle};
    });
    return {fields,radios};
  });
}

function aligned(fields, context) {
  for (const field of fields) {
    assert.ok(Math.abs(field.delta) <= 1.5, `${context}: ${field.label} vertical offset ${field.delta.toFixed(2)}px`);
  }
  const leftEdges = fields.map(field => field.controlLeft);
  assert.ok(Math.max(...leftEdges)-Math.min(...leftEdges) <= 1, `${context}: control column must align`);
}

function radioAppearance(radios, context) {
  for (const radio of radios) {
    assert.equal(radio.width, 16, `${context}: Fluent radio indicator is 16px`);
    assert.ok(radio.radius >= radio.width / 2, `${context}: radio must be circular, not a checkbox`);
    assert.equal(radio.background, 'rgba(0, 0, 0, 0)', `${context}: radio uses an unfilled circular ring`);
    assert.equal(radio.dotScale, radio.checked ? 0.625 : 0, `${context}: radio dot scale`);
    if (radio.checked && !radio.disabled) {
      assert.equal(radio.dotColor, radio.border, `${context}: dot and ring share the brand color`);
      assert.notEqual(radio.labelColor, radio.border, `${context}: selected label stays neutral`);
    }
  }
}

let browser;
(async () => {
  fs.mkdirSync(snapshots, {recursive:true});
  browser = await chromium.launch({executablePath:process.env.BATCH_FORM_TEST_BROWSER || 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',headless:true});
  for (const scale of [1, 1.25]) {
    for (const theme of ['light', 'dark']) {
      const context = await browser.newContext({viewport:{width:1440,height:980},deviceScaleFactor:scale,colorScheme:theme});
      const page = await context.newPage();
      const errors = [];
      page.on('pageerror', error => errors.push(error.message));
      await page.route('**/*', async route => {
        const url = new URL(route.request().url());
        assert.equal(url.origin, origin, 'the fixture must not contact a backend or external server');
        if (url.pathname === '/') return route.fulfill({contentType:'text/html',body:html});
        if (url.pathname === '/project-detail.css') return route.fulfill({contentType:'text/css',body:componentCss});
        if (url.pathname === '/favicon.ico') return route.fulfill({status:204});
        const file = assets.get(url.pathname);
        assert.ok(file, `unexpected fixture asset: ${url.pathname}`);
        return route.fulfill({contentType:file.endsWith('.css')?'text/css':'application/javascript',body:fs.readFileSync(file)});
      });
      await page.addInitScript(theme => {
        document.addEventListener('DOMContentLoaded', () => {
          document.documentElement.dataset.systemTheme = theme;
          document.documentElement.style.colorScheme = theme;
          document.documentElement.style.setProperty('--system-theme-accent', '#0078d4');
          document.documentElement.style.setProperty('--system-accent-foreground', '#ffffff');
        }, {once:true});
      }, theme);
      await page.goto(origin, {waitUntil:'networkidle'});
      const dialog = page.getByRole('dialog', {name:'批量执行',exact:true});
      await dialog.waitFor();
      // In production these component styles can be lazy-loaded after the theme.
      for (const name of ['el-radio.css','el-form-item.css']) {
        await page.addStyleTag({path:path.join(root,'node_modules/element-plus/theme-chalk',name)});
      }
      const baseline = await measurement(page);
      console.log(`${theme} @${scale}: ${JSON.stringify(baseline)}`);
      if (scale === 1) await page.locator('.app-dialog.el-dialog').screenshot({path:path.join(snapshots, `${theme}-${captureOnly?'before':'after'}.png`)});
      if (captureOnly) { await context.close(); continue; }
      aligned(baseline.fields, `${theme} @${scale}`);
      radioAppearance(baseline.radios, `${theme} @${scale}`);
      const checkboxRadius = await page.locator('.el-checkbox__inner').evaluate(el => parseFloat(getComputedStyle(el).borderRadius));
      assert.ok(checkboxRadius < 7, 'checkbox keeps its square indicator');
      const all = dialog.getByRole('radio', {name:'全部目标',exact:true});
      const selected = dialog.getByRole('radio', {name:'选择目标',exact:true});
      await dialog.locator('.el-radio').first().hover();
      const hovered = await measurement(page);
      assert.notEqual(hovered.radios[0].border, baseline.radios[0].border, 'checked radio has a brand hover state');
      radioAppearance(hovered.radios, 'hover');
      await page.mouse.move(0, 0);
      await all.focus();
      await page.keyboard.press('ArrowRight');
      assert.equal(await selected.isChecked(), true, 'arrow key selects the other exclusive scope');
      assert.equal(await all.isChecked(), false, 'scope remains mutually exclusive');
      await dialog.getByText('请选择要执行的目标', {exact:true}).waitFor();
      aligned((await measurement(page)).fields, 'selected target field');
      const focus = await selected.locator('../..').evaluate(el => getComputedStyle(el).outlineStyle);
      assert.equal(focus, 'solid', 'keyboard focus has a visible Fluent outline');
      await dialog.getByText('全部目标', {exact:true}).click();
      assert.equal(await selected.isChecked(), false, 'mouse selection preserves exclusivity');
      await page.evaluate(() => { window.fixture.disabled.value = true; });
      assert.equal(await all.isDisabled(), true);
      assert.equal(await selected.isDisabled(), true);
      await dialog.getByText('选择目标', {exact:true}).click({force:true});
      assert.equal(await all.isChecked(), true, 'disabled radios cannot change scope');
      const disabled = await measurement(page);
      assert.notEqual(disabled.radios[0].border, baseline.radios[0].border, 'disabled selection does not retain its brand ring');
      radioAppearance(disabled.radios, 'disabled');
      await page.evaluate(() => { window.fixture.disabled.value = false; window.fixture.labelPosition.value = 'top'; });
      for (const field of (await measurement(page)).fields) {
        assert.equal(field.labelMarginBottom, '6px', 'top label retains its spacing');
        assert.ok(Math.abs(field.topGap-6) <= 1, 'top label remains above, not beside, its control');
      }
      await page.evaluate(() => { window.fixture.labelPosition.value = 'right'; });
      aligned((await measurement(page)).fields, 'right labels');
      await page.evaluate(() => { window.fixture.labelPosition.value = 'left'; window.fixture.itemLabelPosition.value = 'top'; });
      const itemTop = (await measurement(page)).fields.find(field => field.label === '参数');
      assert.equal(itemTop.labelMarginBottom, '6px', 'per-field top labels use top-label geometry');
      assert.ok(Math.abs(itemTop.topGap-6) <= 1);
      await page.evaluate(() => { window.fixture.itemLabelPosition.value = undefined; window.fixture.appendToBody.value = true; });
      radioAppearance((await measurement(page)).radios, 'teleported dialog');
      aligned((await measurement(page)).fields, 'teleported dialog');
      await page.emulateMedia({forcedColors:'active'});
      const forced = await measurement(page);
      assert.equal(forced.radios[0].dotColor, forced.radios[0].border, 'forced colors preserve the selected dot and ring');
      assert.equal(forced.radios[0].dotScale, 0.625);
      assert.deepEqual(errors, []);
      await context.close();
    }
  }
  console.log(captureOnly ? 'Captured baseline form geometry.' : 'PASS: real batch form alignment, circular radio states, mouse/keyboard, disabled, top/right labels, teleport, light/dark and 125% DPI.');
})().catch(error => { console.error(error); process.exitCode = 1; }).finally(async () => { await browser?.close(); });

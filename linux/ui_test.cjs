// UI only. Chromium is served from disk, with all system operations intercepted.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');
const domains = fs.readFileSync(path.join(__dirname,'smartdns-domains.txt'),'utf8').trim().split(/\r?\n/);
const base = 'http://127.0.0.1:19899/';
const key = 'b'.repeat(48);
const host = 'b'.repeat(32)+'.dot.privetdns.ru';
const csp = fs.readFileSync(path.join(__dirname, 'main.go'),'utf8')
  .match(/"Content-Security-Policy", "([^"]+)"/)[1];
for (const width of [1366, 375, 320]) {
  test('Connect interface at ' + width + 'px', async t => {
    const browser = await chromium.launch({executablePath: process.env.CHROMIUM_PATH});
    t.after(() => browser.close());
    const page = await browser.newPage({viewport:{width,height:width < 400 ? 724 : 768}, reducedMotion:'reduce'});
    page.setDefaultTimeout(3400);
    const errors = [], actions = [];
    let installed = false, healthy = false, offline = false;
    page.on('pageerror', err => errors.push(err.name));
    page.on('console', msg => { if (msg.type() === 'error' && !msg.text().includes('ERR_FAILED')) errors.push(msg.text().slice(0,40)); });
    await page.route('**/*',async route=>{
      const request = route.request();
      if (!request.url().startsWith(base)) { errors.push('external request'); return route.abort(); }
      const resource = new URL(request.url()).pathname.slice(1);
      const name = resource || 'index.html';
      if (['app.js','app.css','index.html','mark.svg','InterVariable.woff2'].includes(name))
        return route.fulfill({path:path.join(__dirname,'ui',name),headers:{'Content-Security-Policy':csp}});
      assert.equal(request.headers()['x-privetdns-session'],key);
      if (resource==='api/status') return offline ? route.abort() : route.fulfill({json:{installed,healthy,domains}});
      assert.equal(request.method(),'POST');
      if (resource==='api/install') {
        assert.ok(request.postDataJSON().host===host);
        installed = healthy = true;
      } else {
        assert.equal(resource,'api/remove');
        installed = healthy = false;
      }
      actions.push(resource);
      return route.fulfill({json:{message:'ok'}});
    });
    const check = async state => {
      await page.locator('body[data-state="'+state+'"]').waitFor();
      await page.evaluate(()=>document.fonts.ready);
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth), true);
      if(process.env.SCREENSHOT_DIR) await page.screenshot({path:path.join(process.env.SCREENSHOT_DIR,'linux-'+width+'-'+state+'.png'),fullPage:true});
    };
    await page.goto(base+'#'+key);
    await check('off');
    await page.click('#domains');
    assert.equal(await page.locator('#results li').count(), domains.length);
    await page.fill('#search','www.gstatic.com');
    assert.ok((await page.textContent('#results')).includes('www.gstatic.com'));
    await page.keyboard.press('Escape');
    await page.click('#help');
    assert.equal(await page.isVisible('#tutorial'),true);
    await page.click('#close');
    await page.fill('#hostname','invalid');
    await page.click('#reveal');
    assert.equal(await page.getAttribute('#hostname','type'),'text');
    await page.click('#connect');
    assert.equal(await page.getAttribute('#hostname','type'),'password');
    assert.equal(await page.isVisible('#message'),true);
    assert.deepEqual(actions,[]);
    await page.fill('#hostname',' '+host.toUpperCase()+'. ');
    await page.press('#hostname','Enter');
    await check('on');
    assert.equal(await page.inputValue('#hostname'),'');
    assert.equal(await page.isVisible('#hostname'),false);
    await page.click('#remove');
    await page.click('#cancel');
    assert.deepEqual(actions,['api/install']);
    healthy=false;
    await page.click('#refresh');
    await check('repair');
    await page.click('#remove');
    await page.click('#confirm');
    await check('off');
    assert.deepEqual(actions,['api/install','api/remove']);
    offline=true;
    await page.click('#refresh');
    await check('error');
    assert.equal(await page.isVisible('#connect'),false);
    offline=false;
    await page.click('#refresh');
    await check('off');
    await page.goto(base+'?missing');
    await check('error');
    assert.equal(await page.isVisible('#refresh'),false);
    assert.deepEqual(errors,[]);
  });
}

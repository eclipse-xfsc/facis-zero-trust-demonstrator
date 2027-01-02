// The operator's browser for kind.sh: Playwright Chromium logs in with Keycloak (code + PKCE) as
// demo-operator and as demo-observer, opens Security feed, selects the Participant run and records
// what the page shows. Passwords are read from PERSONAS and never printed.
// Environment: PLAYWRIGHT_MODULE, ORIGIN, OUT, PERSONAS, PARTICIPANT_RUN, GUARD_RUN, SERVED_ID, REFUSED_ID.
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
const {chromium} = createRequire(import.meta.url)(process.env.PLAYWRIGHT_MODULE);
const {ORIGIN, OUT, PARTICIPANT_RUN, GUARD_RUN, SERVED_ID, REFUSED_ID} = process.env;
const secrets = Object.fromEntries(fs.readFileSync(process.env.PERSONAS, 'utf8').trim().split('\n').map(l => l.split(/=(.*)/s).slice(0, 2)));
const log = line => console.log(new Date().toISOString() + '  ' + line);

const browser = await chromium.launch({args: ['--host-resolver-rules=MAP ui.zt74.test 127.0.0.1, MAP id.zt74.test 127.0.0.1']});
// The front's certificate is from the run's local CA, which this throwaway browser profile does not hold.
async function session(role) {
  const context = await browser.newContext({ignoreHTTPSErrors: true, viewport: {width: 1440, height: 1500}});
  const page = await context.newPage();
  await page.goto(ORIGIN + '/dev/facis-demo/');
  await page.locator('header .login-button', {hasText: 'Log in'}).click();
  await page.waitForURL(/id\.zt74\.test/);
  log(role + ': at the identity provider ' + new URL(page.url()).pathname + ' (code_challenge_method=' + new URL(page.url()).searchParams.get('code_challenge_method') + ')');
  await page.fill('#username', 'demo-' + role);
  await page.fill('#password', secrets['DEMO_' + role.toUpperCase() + '_PASSWORD']);
  await page.click('#kc-login');
  await page.waitForURL(ORIGIN + '/dev/facis-demo/**');
  const label = await page.locator('.identity-label').textContent({timeout: 30000});
  log(role + ': logged in, header shows "' + label.trim() + '"');
  await page.getByRole('button', {name: 'Security feed'}).click();
  return {context, page};
}
async function select(page, run) {
  await page.getByLabel('Producer run ID').fill(run);
  await page.getByLabel('Producer run ID').press('Enter');
  await page.locator('p', {hasText: 'Run: '}).locator('code', {hasText: run}).waitFor({timeout: 30000});
}
const rows = page => page.$$eval('table.feed-history tbody tr', trs => trs.map(tr => [...tr.cells].map(td => td.textContent.trim())));

for (const role of ['operator', 'observer']) {
  const {context, page} = await session(role);
  await select(page, PARTICIPANT_RUN);
  // Wait until the history holds both requests (replay from sequence zero plus the live stream).
  for (let i = 0; i < 60; i++) {
    const text = (await rows(page)).map(r => r.join(' ')).join('\n');
    if (text.includes(SERVED_ID) && text.includes(REFUSED_ID) && text.includes('registration')) break;
    await page.waitForTimeout(2000);
  }
  const history = await rows(page);
  const status = await page.locator('section[aria-labelledby="feed-title"] p[role="status"]').textContent();
  const panels = await page.$$eval('ul.feed-observations li', lis => lis.map(li => li.innerText));
  // What the page shows, not what was asked for: the run line and the signed-in identity.
  const shownRun = await page.locator('p', {hasText: 'Run: '}).locator('code').first().textContent();
  const identity = (await page.locator('.identity-label').textContent()).trim();
  fs.writeFileSync(path.join(OUT, `browser-${role}.json`), JSON.stringify({role, identity, at: new Date().toISOString(),
    shown_run: shownRun.trim(), status: status.trim(), panels, history}, null, 1));
  await page.screenshot({path: path.join(OUT, role === 'operator' ? 'browser-events.png' : 'browser-events-observer.png'), fullPage: true});
  log(role + ': ' + history.length + ' events of ' + PARTICIPANT_RUN + ' shown; status "' + status.trim() + '"');
  if (role === 'operator') {
    // The refusal from the guard's side: its run shows the denial for the same request window.
    await select(page, GUARD_RUN);
    await page.locator('ul.feed-observations li').first().waitFor({timeout: 30000});
    const guardPanels = await page.$$eval('ul.feed-observations li', lis => lis.map(li => li.innerText));
    fs.writeFileSync(path.join(OUT, 'browser-guard.json'), JSON.stringify({run: GUARD_RUN, at: new Date().toISOString(), panels: guardPanels}, null, 1));
    await page.screenshot({path: path.join(OUT, 'refused-view-guard.png'), fullPage: true});
    // The Participant's refused request on its own: its row, highlighted, and no success under that ID.
    await select(page, PARTICIPANT_RUN);
    await page.locator('table.feed-history').waitFor({timeout: 30000});
    await page.$$eval('table.feed-history tbody tr', (trs, id) => trs.forEach(tr => {
      if (tr.textContent.includes(id)) tr.style.outline = '3px solid #c62828';
    }), REFUSED_ID);
    await page.locator('table.feed-history').screenshot({path: path.join(OUT, 'refused-view.png')});
    log('operator: guard run ' + GUARD_RUN + ' panels: ' + guardPanels.map(p => p.replace(/\s+/g, ' ')).join(' | '));
  }
  await context.close();
}
await browser.close();

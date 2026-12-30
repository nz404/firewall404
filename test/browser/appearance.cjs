// Run with Node, playwright-core and a local Chrome installation.
const assert = require('node:assert/strict');
const { chromium } = require('playwright-core');
const path = require('node:path');

(async () => {
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    const errors = [];
    let dashboardReads = 0, conntrackReads = 0;
    let missing = false;
    let zoneWrites = 0, reads = 0, writes = 0;
    page.on('pageerror', e => errors.push(e.message));
    let signedIn = false;
    const user = { user: 'admin', role: 'admin', lang: 'en', theme: 'light', csrf: 'test', remainingMs: 600000, appVersion: '2.1.0' };
    const replies = {
      history: {entries: [
        {id: 2, at: '2026-12-27 13:22:03', actor: 'admin', operation: 'backend'},
        {id: 1, at: '2026-12-27 11:03:11', actor: 'system', operation: 'baseline'},
      ], plan: {hour: 2, recipient: '', enabled: false}, files: []},
      protection: {
        Catalog: [{kind:'ip',url:'https://www.spamhaus.org/drop/drop_v4.json'}, {kind:'ads',url:'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt'}],
        Logging: true, Hits: {}, Events: [], Feeds: [],
      },
      services: {Running: false, Error: '', Leases: []},
      packets: { available: true, skipped: 1, events: [
        { time: 3000, rule: '2', action: 'drop', chain: 'forward', source: '2001:db8::5', destination: '2001:db8::1', dport: 443, proto: 'tcp', in: 'eth0', out: 'eth1' },
        { time: 2000, rule: 'DEFAULT', action: 'accept', chain: 'input', source: '192.0.2.2', destination: '192.0.2.1', dport: 53, proto: 'udp', in: 'eth0' },
      ] },
      me: user, state: { paused: false, zoneDraft:{eth0:"LAN"}, rules: [], interfaces: [], revision: '1', allowlist: '::/0' },
      settings: { sessions: [], users: [], policy: { backend: 'auto', minutes: 10, attempts: 5, retention: 0 } },
      inventory: { Links: [{ Name: 'eth0', Type: 'device', RX: 12, TX: 41, RXPackets: 3, TXPackets: 4, Owner: 'NetworkManager' }], Routes: [], Addresses: [] },
    };
    await page.route('**/*', async route => {
      const req = route.request(), url = new URL(req.url());
      if (url.host !== 'panel.test') return route.abort();
      if (!url.pathname.startsWith('/api/')) return route.fulfill({
        path: path.join(__dirname, '../../internal/webui/public', url.pathname === '/' ? 'index.html' : url.pathname.slice(1)),
      });
      const op = url.pathname.slice(5);
      if (op === 'me' && !signedIn)
        return route.fulfill({ status: 401, json: { error: 'Silakan login' } });
      if (op === 'packets') reads++;
      if (req.method() !== 'GET') writes++;
      let result = replies[op];
      if (op === 'history/read') result = {version: 6, backend: req.postDataJSON().id === 2 ? 'iptables' : 'auto', rules: [], aliases: []};
      if (op === 'dashboard') {
        dashboardReads++;
        result = {
          time: Date.UTC(2026, 11, 27) + dashboardReads * 2000,
          memory: {used: 536870912, total: 1073741824}, disk: missing ? null : {used: 3221225472, total: 10737418240},
          cpu: 18.7, uptime: 104985, liveLog: !missing, links: [
            {name: 'eth0', rx: 23708022, tx: 12414533, in: dashboardReads * 800000, out: 301000},
            {name: 'eth1', rx: 0, tx: 0, in: 0, out: 0},
          ],
        };
      }
      if (op === 'conntrack') {
        conntrackReads++;
        result = missing ? {available: false} : {available: true, limited: true, rows: [
          {proto: 'TCP', source: '[2001:db8::2]:48209', destination: '[2001:db8::1]:443', state: 'ESTABLISHED', ttl: 33},
          {proto: 'UDP', source: '192.0.2.2:45844', destination: '192.0.2.1:53', state: 'REPLIED', ttl: 24},
        ]};
      }
      if (op === 'ha') result = {Running:false};
      if (op === 'routing') result = {Version:'zebra version 10.3',Running:false,Routes:''};
      if (op === 'inspection') result = {Version:'Suricata 8.0.9',CPUs:2,AvailableMB:3100,Rules:24000,Events:[
        {Time:'2026-12-29 10:04',SID:2000001,Interface:'IDS eth0',Source:'192.0.2.4',Destination:'192.0.2.8',Action:'allowed',Message:'Test signature'}]};
      if (op === 'shaping') result = {Modules:['sch_cake','ifb','sch_ingress','cls_matchall','act_mirred'],Active:[]};
      if (op === 'multiwan') result = {Links:[],History:[{Time:Date.UTC(2026,11,28),Family:4,From:'wan1',To:'wan0',Reason:'failback'}]};
      if (op === 'geo/prepare') result = {countries:req.postDataJSON().countries, month:'2026-12', digest:'test', count:912};
      if (op === 'wg/new') result = {key: 'A'.repeat(43)+'='};
      if (op === 'zones/preview') {
        const { zones } = req.postDataJSON();
        assert.equal(zones.enabled, true);
        if (zones.ha) {
          assert.deepEqual(zones.ha,{device:'eth0',vip:'192.0.2.254',link:'sync0',local:'10.40.0.1',peer:'10.40.0.2',witness:'10.40.0.3',vrid:44});
          return route.fulfill({json:{script:'HA preview',zoneProof:'review'}});
        }
        if (zones.routing) {
          assert.deepEqual(zones.routing,{routerID:'192.0.2.1',asn:65001,peers:[
            {device:'eth0',address:'192.0.2.2',remoteAS:65002,import:'198.51.100.0/24',export:''}],
            areas:[{device:'wan0',network:'192.0.3.0/24',area:'0.0.0.0',passive:true}]});
          return route.fulfill({json:{script:'FRR preview',zoneProof:'review'}});
        }
        if (zones.inspection) {
          assert.deepEqual(zones.inspection.sensors,[{device:'eth0',mode:'ips'}]);
          assert.equal(zones.inspection.failure,'closed');
          assert.deepEqual(zones.inspection.suppressed,[2000001]);
          return route.fulfill({json:{script:'IPS preview',zoneProof:'review'}});
        }
        if (zones.shaping) {
          assert.deepEqual(zones.shaping,[{device:'wan0',upload:10000,download:50000,fair:true}]);
          return route.fulfill({json:{script:'CAKE preview',zoneProof:'review'}});
        }
        if (zones.multiwan) {
          assert.equal(zones.multiwan.links.length,2);
          assert.equal(zones.multiwan.links[1].device,'wan1');
          assert.equal(zones.multiwan.links[0].targets,'198.51.100.10,198.51.100.11');
          assert.equal(zones.multiwan.nat,true);
          return route.fulfill({json:{script:'WAN preview',zoneProof:'review'}});
        }
        if (zones.geoip) {
          assert.equal(zones.geoip.countries,'ID,JP');
          assert.equal(zones.geoip.zone,'WAN');
          assert.equal(zones.geoip.direction,'out');
          return route.fulfill({json:{script:'GeoIP preview',zoneProof:'review'}});
        }
        if (zones.wireguard) {
          assert.equal(zones.wireguard[0].peers[0].name,'Phone');
          assert.deepEqual(zones.groups.at(-1),{name:'VPN',interfaces:['wg4040']});
          return route.fulfill({json:{script:'WireGuard preview',zoneProof:'review'}});
        }
        if (zones.protection) {
          assert.equal(zones.protection.ip, 'monitor');
          if (replies.protection.Events.length) assert.deepEqual(zones.protection.allow,['198.51.100.30']);
          return route.fulfill({json: {script:'Protection preview', zoneProof:'review'}});
        }
        if (zones.services) {
          const scope = zones.services.scopes[0];
          assert.equal(scope.device, 'eth0');
          assert.equal(scope.dhcp.gateway, '192.0.2.1');
          assert.equal(scope.dhcp.static[0].ip, '192.0.2.20');
          assert.equal(scope.dns, true);
          assert.equal(zones.services.hosts[0].name, 'test.home');
          return route.fulfill({json: {script:'Service preview', zoneProof:'review'}});
        }
        assert.deepEqual(zones.groups, [{ name: 'GUEST', interfaces: ['eth0'] }]);
        assert.equal(zones.rules[0].to, 'HOST');
        assert.equal(zones.rules[0].logging, true);
        assert.equal(zones.logDefaults, true);
        result = { script: 'Zone preview', zoneProof: 'review' };
      }
      if (op === 'zones/apply') {
        assert.equal(req.postDataJSON().zoneProof, 'review');
        zoneWrites++;
        result = {};
      }
      if (op === 'preferences') {
        const body = req.postDataJSON();
        assert.deepEqual(Object.keys(body).sort(), ['lang', 'theme']);
        Object.assign(user, body);
        result = body.lang === 'id' ? body : null;
      }
      if (op === 'network/preview' || op === 'restore/preview') result = { script: 'Previewed', proof: 'test', revision: '1' };
      if (op === 'network/apply') {
        const body = req.postDataJSON();
        assert.equal(body.network.proof, 'test');
        assert.equal(body.network.override, true);
        assert.equal(body.network.steps[0].name, 'eth0');
        assert.equal(body.password, undefined);
        result = {};
      }
      if (op === 'policy') { user.verified = true; result = {}; }
      return route.fulfill({ contentType: 'application/json', body: JSON.stringify(result) });
    });
    const cachedDisplay = () => page.evaluate(() => JSON.parse(localStorage.getItem('firewall404.display')));
    const expectTheme = async theme => {
      await page.waitForFunction(value => document.documentElement.dataset.theme === value, theme);
      assert.equal(await page.locator('html').evaluate(el => getComputedStyle(el).colorScheme), theme);
    };
    await page.emulateMedia({colorScheme: 'dark'});
    await page.goto('https://panel.test/');
    await page.waitForSelector('#login');
    await expectTheme('dark');
    await page.selectOption('#loginLang', 'id');
    assert.deepEqual(await cachedDisplay(), ['id', 'auto']);
    await page.emulateMedia({colorScheme: 'light'});
    await expectTheme('light');
    await page.emulateMedia({colorScheme: 'dark'});
    await page.reload();
    await page.waitForSelector('#login');
    await expectTheme('dark');
    assert.equal(await page.inputValue('#loginLang'), 'id');
    signedIn = true;
    await page.reload();
    await page.waitForSelector('#identity strong');
    await expectTheme('light');
    assert.deepEqual(await cachedDisplay(), ['en', 'light']);
    assert.equal(dashboardReads, 0);
    await page.click('#dashBtn');
    await page.waitForSelector('#flowRows tr');
    await page.waitForSelector('#dashChart path.in', { state: 'attached' });
    assert.equal(await page.innerText('#ramValue'), '50.0%');
    assert.equal(await page.innerText('#diskValue'), '30.0%');
    assert.equal(await page.innerText('#cpuValue'), '18.7%');
    assert.match(await page.innerText('#flowStatus'), /Partial sample/);
    await page.fill('#flowFilter', '2001:db8');
    assert.equal(await page.locator('#flowRows tr').count(), 1);
    await page.fill('#flowFilter', '');
    await page.waitForFunction(() => document.querySelector('#dashChart path.in')?.getAttribute('d').includes('L'));
    for (const width of [320, 375, 768, 1024, 1152, 1366]) {
      await page.setViewportSize({width, height: 900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, 'dashboard ' + width);
      if (process.env.FW404_SCREENSHOTS && [375, 1366].includes(width))
        await page.screenshot({path: path.join(process.env.FW404_SCREENSHOTS, 'dashboard-' + width + '.png'), fullPage: true});
    }
    await page.evaluate(() => {
      Object.defineProperty(document, 'hidden', {value: true, configurable: true});
      document.dispatchEvent(new Event('visibilitychange'));
    });
    const hiddenReads = dashboardReads;
    await page.waitForTimeout(2200);
    assert.equal(dashboardReads, hiddenReads);
    assert.equal(await page.locator('#flowRows tr').count(), 0);
    await page.evaluate(() => {
      delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await page.waitForSelector('#flowRows tr');
    await page.waitForSelector('#dashChart path.in', { state: 'attached' });
    await page.selectOption('#dashLink', 'eth1');
    assert.equal(await page.innerText('#rxRate'), '0 b/s');
    assert.equal(writes, 0);
    await page.click('#home');
    const count = dashboardReads;
    await page.waitForTimeout(2200);
    assert.equal(dashboardReads, count);
    assert.equal(await page.locator('#flowRows tr').count(), 0);
    missing = true;
    await page.click('#dashBtn');
    await page.getByText('Conntrack unavailable', { exact: true }).waitFor();
    assert.equal(await page.innerText('#diskValue'), '—');
    assert.equal(await page.locator('#dashServices .active').count(), 3);
    missing = false;
    await page.click('#settingsBtn');
    await page.waitForSelector('#appVersion:not(:empty)');
    const themeSelect = '#preferences [name=theme]';
    assert.equal(await page.textContent(themeSelect + ' [value=auto]'), 'Auto (follow system)');
    await page.selectOption(themeSelect, 'auto');
    await page.click('#preferences button');
    await expectTheme('dark');
    assert.equal(user.theme, 'auto');
    await page.reload();
    await page.waitForSelector('#identity strong');
    await page.click('#settingsBtn');
    await page.waitForSelector('#appVersion:not(:empty)');
    const savedWrites = writes;
    for (const scheme of ['dark', 'light', 'dark']) {
      await page.emulateMedia({colorScheme: scheme});
      await expectTheme(scheme);
      assert.equal(await page.inputValue(themeSelect), 'auto');
      assert.deepEqual(await cachedDisplay(), ['en', 'auto']);
      assert.equal(writes, savedWrites);
      if (process.env.FW404_SCREENSHOTS)
        await page.screenshot({path: path.join(process.env.FW404_SCREENSHOTS, 'theme-' + scheme + '.png'), animations: 'disabled'});
    }
    for (const width of [320, 375, 768, 1366]) {
      await page.setViewportSize({width, height: 900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, 'theme ' + width);
    }
    replies.state.paused = true;
    await page.emulateMedia({colorScheme: 'light'});
    await expectTheme('light');
    for (const [lang, theme] of [['id', 'dark'], ['en', 'light']]) {
      await page.selectOption('#preferences [name=lang]', lang);
      await page.selectOption('#preferences [name=theme]', theme);
      await page.click('#preferences button');
      await page.waitForSelector('html[lang=' + lang + '][data-theme=' + theme + '] #account');
      assert.equal(await page.textContent(themeSelect + ' [value=auto]'),
        lang === 'id' ? 'Otomatis (ikuti sistem)' : 'Auto (follow system)');
      await page.emulateMedia({colorScheme: theme});
      await page.emulateMedia({colorScheme: theme === 'dark' ? 'light' : 'dark'});
      await page.evaluate(() => new Promise(requestAnimationFrame));
      await expectTheme(theme);
      assert.deepEqual(await cachedDisplay(), [lang, theme]);
      assert.equal(await page.isVisible('#auth'), false);
      assert.equal((await page.innerText('#settingsBtn')).trim(), lang === 'id' ? 'Pengaturan' : 'Settings');
    }
    await page.click('[data-pane=notifications]');
    assert.equal(await page.locator('#notifications input[type=password]').count(), 3);
    assert.equal(await page.locator('#notifications button:disabled').count(), 2);
    await page.fill('#notifications [data-provider=discord] input', 'dummy');
    await page.click('#notifications [data-provider=discord] .primary');
    await page.waitForSelector('#auth');
    await page.click('#abort');
    assert.equal(await page.inputValue('#notifications [data-provider=discord] input'), '');
    await page.click('[data-pane=policy]');
    await page.click('#policyForm button');
    await page.fill('#auth [name=password]', '12345678');
    await page.click('#auth .primary');
    await page.waitForSelector('#auth', { state: 'hidden' });
    await page.click('#policyForm button');
    await page.waitForSelector('#auth');
    assert.equal(await page.isVisible('#auth [name=password]'), false);
    await page.click('#abort');
    await page.click('#netBtn');
    await page.waitForSelector('#netList li');
    assert.equal(await page.locator('#netList button').count(), 0);
    await page.check('#override');
    assert.equal(await page.locator('#netList button').count(), 2);
    for (const width of [375, 1024, 1366]) {
      await page.setViewportSize({width, height: 800});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    }
    await page.locator('#netList button').first().click();
    await page.click('#netReview .primary');
    await page.waitForSelector('#auth');
    assert.equal(await page.isVisible('#auth [name=password]'), false);
    await page.click('#auth .primary');
    await page.waitForFunction(() => !document.getElementById('override').checked);
    await page.click('[data-view=Zones]');
    assert.equal(await page.isChecked('#zoneEnabled'),false);
    assert.equal(await page.locator('#zonePanel .linuxInputs select').first().inputValue(),'LAN');
    assert.equal(await page.isVisible('#safeWarning'),true);
    replies.state.paused=false;
    await page.check('#zoneEnabled');
    await page.fill('#zonePanel input[placeholder]', 'guest');
    await page.getByRole('button', { name: 'Add zone', exact: true }).click();
    await page.selectOption('#zonePanel .linuxInputs select', 'GUEST');
    await page.locator('#zonePanel').getByRole('button', { name: 'Add rule' }).click();
    for (const width of [375, 1024, 1366]) {
      await page.setViewportSize({ width, height: 800 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    }
    await page.check('#zonePanel .zoneRow [type=checkbox]');
    await page.check('#zonePanel > label:nth-of-type(2) input');
    await page.click('#zoneReview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites, 0);
    await page.click('#zoneReview');
    await page.click('#netReview .primary');
    await page.click('#auth .primary');
    await page.waitForSelector('#zoneEnabled:not(:checked)');
    assert.equal(await page.isVisible('#safeWarning'),false);
    assert.equal(zoneWrites, 1);
    replies.state.zones = {enabled: true, groups: [{name: 'LAN', interfaces: ['eth0']}, {name: 'WAN', interfaces: ['wan0','wan1']}]};
    replies.inventory.Addresses = [{Step: {name:'eth0', cidr:'192.0.2.1/24'}}];
    await page.click('#netRefresh');
    await page.waitForSelector('#zoneEnabled:checked');
    await page.click('[data-view=HA]');
    const ha=page.locator('#haPanel');
    await ha.locator('select').selectOption('eth0');
    for (const [i,value] of ['192.0.2.254','sync0','10.40.0.1','10.40.0.2','10.40.0.3','44'].entries())
      await ha.locator('input').nth(i).fill(value);
    for (const width of [1366,390]) {
      await page.setViewportSize({width,height:900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true,'HA '+width);
      if(process.env.FW404_SCREENSHOTS) await ha.screenshot({path:path.join(process.env.FW404_SCREENSHOTS,'ha-'+width+'.png')});
    }
    await ha.locator('button.primary').click();
    await page.waitForSelector('#netReview');
    assert.equal(await page.innerText('#netPreview'),'HA preview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites,1);
    await page.click('[data-view=Routing]');
    const routing=page.locator('#routingPanel');
    await routing.getByText('zebra version 10.3').waitFor();
    assert.equal(await routing.locator('select').count(),0);
    await routing.getByText('Add neighbor').click();
    await routing.getByText('Add network').click();
    for (const [i,value] of ['192.0.2.1','65001','192.0.2.2','65002','198.51.100.0/24','','192.0.3.0/24'].entries())
      await routing.locator('input').nth(i).fill(value);
    await routing.locator('select').last().selectOption('wan0');
    for (const width of [1366,390]) {
      await page.setViewportSize({width,height:900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true,'FRR '+width);
      if(process.env.FW404_SCREENSHOTS) await routing.screenshot({path:path.join(process.env.FW404_SCREENSHOTS,'frr-'+width+'.png')});
    }
    await routing.locator('button.primary').click();
    await page.waitForSelector('#netReview');
    assert.equal(await page.innerText('#netPreview'),'FRR preview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites,1);
    await page.click('[data-view=Inspection]');
    const inspect = page.locator('#inspectionPanel');
    await inspect.getByText('Update ET Open').waitFor();
    assert.equal(await inspect.locator('select').first().inputValue(),'off');
    await inspect.locator('select').first().selectOption('ips');
    await inspect.locator('select').last().selectOption('closed');
    await inspect.locator('input').fill('absent');
    await inspect.getByText('No matching alerts.').waitFor();
    await inspect.locator('input').fill('2000001');
    for (const width of [1366,390]) {
      await page.setViewportSize({width,height:900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true,'IDS '+width);
      if(process.env.FW404_SCREENSHOTS) await inspect.screenshot({path:path.join(process.env.FW404_SCREENSHOTS,'ids-'+width+'.png')});
    }
    await inspect.getByText('Suppress alert',{exact:true}).click();
    await inspect.getByText('Suppressed · SID 2000001').waitFor();
    await inspect.locator('button.primary').click();
    await page.waitForSelector('#netReview');
    assert.equal(await page.innerText('#netPreview'),'IPS preview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites,1);
    await page.click('[data-view=Shaping]');
    const shape = page.locator('#shapePanel');
    await shape.getByText('Kernel support').waitFor();
    assert.equal(await shape.locator('input:checked').count(),0);
    const firstWAN = shape.locator('.zoneRow').first();
    await firstWAN.locator('input[type=checkbox]').first().check();
    await firstWAN.locator('input[type=number]').first().fill('10000');
    await firstWAN.locator('input[type=number]').last().fill('50000');
    await firstWAN.locator('input[type=checkbox]').last().check();
    for (const width of [1366,390]) {
      await page.setViewportSize({width,height:900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true,'CAKE '+width);
      if(process.env.FW404_SCREENSHOTS) await shape.screenshot({path:path.join(process.env.FW404_SCREENSHOTS,'cake-'+width+'.png')});
    }
    await shape.locator('button.primary').click();
    await page.waitForSelector('#netReview');
    assert.equal(await page.innerText('#netPreview'),'CAKE preview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites,1);
    await page.click('[data-view=MultiWAN]');
    const wan = page.locator('#wanPanel');
    await wan.locator('summary').click();
    for (let i=0; i<2; i++) {
      await wan.getByPlaceholder('192.0.2.10').nth(i).fill('192.0.'+(i+2)+'.1');
      await wan.getByPlaceholder('192.0.2.1',{exact:true}).nth(i).fill('192.0.'+(i+2)+'.2');
      await wan.getByPlaceholder('IP, IP, …').nth(i).fill('198.51.100.10, 198.51.100.11');
    }
    await wan.locator('[type=checkbox]').check();
    for (const width of [1366,390]) {
      await page.setViewportSize({width,height:900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true,'Multi-WAN '+width);
      if(process.env.FW404_SCREENSHOTS) await wan.screenshot({path:path.join(process.env.FW404_SCREENSHOTS,'multiwan-'+width+'.png')});
    }
    await wan.locator('button.primary').click();
    await page.waitForSelector('#netReview');
    assert.equal(await page.innerText('#netPreview'),'WAN preview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites,1);
    await page.click('[data-view=GeoIP]');
    const geo = page.locator('#geoPanel');
    await geo.locator('select').first().selectOption('WAN');
    await geo.locator('select').nth(1).selectOption('out');
    await geo.locator('input').fill('id');
    await geo.locator('select').last().selectOption('JP');
    for (const width of [1366,390]) {
      await page.setViewportSize({width, height:900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true,'GeoIP '+width);
      if (process.env.FW404_SCREENSHOTS) await geo.screenshot({path:path.join(process.env.FW404_SCREENSHOTS,'geoip-'+width+'.png')});
    }
    await geo.locator('button.primary').click();
    await page.waitForSelector('#netReview');
    assert.equal(await page.innerText('#netPreview'),'GeoIP preview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites,1);
    await page.click('[data-view=WireGuard]');
    const vpn = page.locator('#wgPanel');
    await vpn.getByText('Add server',{exact:true}).click();
    await vpn.getByPlaceholder('vpn.example.org').fill('vpn.example.org');
    await vpn.getByPlaceholder('10.88.0.1/24').fill('10.88.0.1/24');
    await vpn.getByText('Add peer',{exact:true}).click();
    await vpn.getByPlaceholder('Phone').fill('Phone');
    await vpn.getByPlaceholder('10.88.0.2').fill('10.88.0.2');
    for (const width of [1366,390]) {
      await page.setViewportSize({width, height:900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true,'WireGuard '+width);
      if (process.env.FW404_SCREENSHOTS) await vpn.screenshot({path:path.join(process.env.FW404_SCREENSHOTS,'wireguard-'+width+'.png')});
    }
    await vpn.getByText('Review changes',{exact:true}).click();
    await page.waitForSelector('#netReview');
    assert.equal(await page.innerText('#netPreview'),'WireGuard preview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites,1);
    await page.click('[data-view=Protection]');
    await page.waitForSelector('#protectReview');
    for (const id of ['ip','lan','dmz']) assert.equal(await page.inputValue('#protect-' + id), 'off');
    assert.equal(await page.locator('#protectionPanel input:checked').count(), 0);
    await page.selectOption('#protect-ip','monitor');
    await page.locator('#protectionPanel .protectToggle input:enabled').first().check();
    for (const width of [1366,390]) {
      await page.setViewportSize({width, height: 900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true,'protection '+width);
      if (process.env.FW404_SCREENSHOTS)
        await page.screenshot({path: path.join(process.env.FW404_SCREENSHOTS, 'protection-' + width + '.png'), fullPage:true});
    }
    await page.click('#protectReview');
    await page.waitForSelector('#netReview');
    assert.equal(await page.innerText('#netPreview'),'Protection preview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites,1);
    replies.state.zones.protection = {ip:'monitor',lan:'off',dmz:'off',feeds:[replies.protection.Catalog[0]]};
    replies.protection.Feeds = [{Source:replies.protection.Catalog[0],Count:128,Updated:Date.now(),Hits:3,ID:'ip-test',Stale:true,Failed:true}];
    replies.protection.Events = [{Client:'192.0.2.35',Target:'198.51.100.30',Action:'monitor',Source:'ip-test',Time:Date.now()}];
    await page.click('#netRefresh');
    await page.waitForSelector('#protectionPanel .protectItem button');
    assert.match(await page.innerText('#protectionPanel'),/Stale/);
    if (process.env.FW404_SCREENSHOTS)
      await page.screenshot({path: path.join(process.env.FW404_SCREENSHOTS,'protection-status.png'), fullPage:true});
    await page.click('#protectionPanel .protectItem button');
    await page.waitForSelector('#netReview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites,1);
    delete replies.state.zones.protection;
    replies.protection.Events=[];
    replies.protection.Feeds=[];
    await page.click('#netRefresh');
    await page.waitForSelector('#protectionPanel .protectItem button',{state:'hidden'});
    await page.click('[data-view=Services]');
    assert.equal(await page.locator('.serviceScope').count(), 1);
    assert.equal(await page.locator('.serviceScope :checked').count(), 0);
    await page.locator('.serviceScope input[type=checkbox]').nth(0).check();
    await page.locator('.serviceScope input[type=checkbox]').nth(1).check();
    for (const [index,value] of ['192.0.2.100','192.0.2.120','192.0.2.1','192.0.2.1','02:00:00:00:00:01=192.0.2.20'].entries())
      await page.locator('.serviceScope .linuxInputs input').nth(index).fill(value);
    await page.locator('#servicePanel > label input').first().fill('198.51.100.1');
    await page.locator('#servicePanel > label input').last().fill('test.home=192.0.2.20');
    for (const width of [375, 1366]) {
      await page.setViewportSize({width, height: 920});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, 'services ' + width);
      if (process.env.FW404_SCREENSHOTS)
        await page.screenshot({path: path.join(process.env.FW404_SCREENSHOTS, 'services-' + width + '.png'), fullPage: true});
    }
    await page.click('#serviceReview');
    await page.waitForSelector('#netReview');
    assert.equal(await page.innerText('#netPreview'), 'Service preview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites, 1);
    await page.click('#home');
    page.once('dialog', dialog => dialog.dismiss());
    await page.setInputFiles('#restore', { name: 'backup.json', mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify({version: 4, rules: [], aliases: [], network: {allow:'::/0'}})) });
    await page.waitForSelector('#netReview');
    await page.click('#netReview [value=cancel]');
    replies.state.interfaces = ['eth0', 'eth1'];
    replies.state.zones = { enabled: true, groups: [{name: 'WAN', interfaces: ['eth0']}] };
    await page.click('#home');
    assert.equal(reads, 0);
    await page.click('#historyPanel summary');
    await page.waitForSelector('#historyTo option', {state: 'attached'});
    await page.click('#compareHistory');
    await page.waitForSelector('#historyDiff');
    assert.match(await page.innerText('#historyDiff'), /- backend = "iptables"/);
    assert.match(await page.innerText('#historyDiff'), /[+] backend = "auto"/);
    assert.equal(await page.isChecked('#backupEnabled'), false);
    const previousSize = page.viewportSize();
    for (const width of [1280, 390]) {
      await page.setViewportSize({width, height: 900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, 'history ' + width);
      if (process.env.FW404_SCREENSHOTS)
        await page.screenshot({path: path.join(process.env.FW404_SCREENSHOTS, 'history-' + width + '.png'), fullPage: true});
    }
    await page.setViewportSize(previousSize);
    await page.click('#previewHistory');
    await page.waitForSelector('#netReview');
    await page.click('#netReview [value=cancel]');
    await page.waitForSelector('#historyDiff', {state: 'hidden'});
    const before = writes;
    await page.click('#packetPanel summary');
    await page.waitForSelector('#packetRows tr');
    await page.click('#packetPause');
    const paused = reads;
    await page.waitForTimeout(1200);
    assert.equal(reads, paused);
    assert.equal(await page.innerText('#packetPause'), 'Resume');
    for (const width of [375, 1024, 1366]) {
      await page.setViewportSize({ width, height: 800 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    }
    await page.fill('#packetFind', 'eth1');
    assert.equal(await page.locator('#packetRows tr').count(), 1);
    await page.fill('#packetFind', '');
    await page.selectOption('#packetVerdict', 'block');
    await page.selectOption('#packetProto', 'udp');
    assert.equal(await page.locator('#packetRows tr').count(), 0);
    await page.selectOption('#packetProto', 'tcp');
    await page.click('#packetPause');
    await page.waitForResponse('**/api/packets');
    assert.ok(reads > paused);
    await page.click('#packetRows button');
    await page.waitForSelector('#editor');
    for (const [key, value] of Object.entries({ id: '', chain: 'forward', action: 'accept', sources6: '2001:db8::5',
      dport: '443', proto: 'tcp', family: 'ipv6', in_if: 'eth0', out_if: 'eth1' }))
      assert.equal(await page.inputValue('#editor [name=' + key + ']'), value, key);
    assert.ok(await page.isDisabled('#save'));
    assert.equal(await page.inputValue('#editor [name=logging]'), '0');
    for (const mode of ['2', '1', '0']) {
      await page.selectOption('#editor [name=logging]', mode);
      assert.equal(await page.evaluate(() => readRuleForm().logging), Number(mode));
    }
    assert.equal(await page.isChecked('#editor [name=enabled]'), false);
    await page.click('#cancel');
    await page.click('#packetPanel summary');
    await page.selectOption('#packetVerdict', 'accept');
    await page.selectOption('#packetProto', 'udp');
    await page.click('#packetRows button');
    await page.waitForSelector('#zonePanel .zoneRow');
    assert.equal(await page.inputValue('#zonePanel .zoneRow input[placeholder="IP / CIDR"]'), '192.0.2.2');
    assert.equal(await page.locator('#zonePanel .zoneRow select').nth(2).inputValue(), 'drop');
    assert.equal(writes, before);
    user.lang = 'id';
    await page.click('#home');
    await page.waitForSelector('html[lang=id]');
    await page.click('#packetPanel summary');
    await page.waitForSelector('#packetRows button');
    assert.equal(await page.innerText('#packetRows button'), 'Buat rule dari baris ini');
    assert.equal(await page.innerText('#historyPanel summary'), 'Riwayat konfigurasi dan backup');
    user.role = 'viewer';
    user.theme = 'dark';
    const flowCount = conntrackReads;
    await page.reload();
    await page.waitForSelector('#identity strong');
    await page.click('#dashBtn');
    await page.waitForSelector('#dashServices .active');
    assert.equal(await page.innerText('#dashboard h2'), 'Dasbor');
    assert.equal(await page.getAttribute('html', 'data-theme'), 'dark');
    assert.equal(await page.innerText('#cpuValue'), '18,7%');
    assert.equal(await page.isVisible('#dashConnections'), false);
    assert.equal(conntrackReads, flowCount);
    assert.deepEqual(errors, []);
    console.log('Appearance, reauthentication and network controls, live log and draft rules, dashboard, services, HA review, FRR review, IDS/IPS review, CAKE review, Multi-WAN review, GeoIP review, WireGuard draft, protection preview and exceptions, history and permissions passed');
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });

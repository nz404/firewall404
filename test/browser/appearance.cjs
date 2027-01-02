// Run with Node, playwright-core and a local Chrome installation.
const assert = require('node:assert/strict');
const { chromium } = require('playwright-core');
const path = require('node:path');
const appVersion = require('node:fs').readFileSync(path.join(__dirname, '../../internal/identity/VERSION'), 'utf8').trim();

(async () => {
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    const errors = [];
    let dashboardReads = 0, conntrackReads = 0;
    let missing = false;
    let zoneWrites = 0, reads = 0, writes = 0, networkPreviews = 0;
    page.on('pageerror', e => errors.push(e.message));
    let signedIn = false;
    const user = { user: 'admin', role: 'admin', lang: 'en', theme: 'light', csrf: 'test', remainingMs: 600000, appVersion };
    const replies = {
      'software/check': {versions:['2.2.3','2.2.0'],armed:true},
      history: {entries: [
        {id: 2, at: '2026-12-27 13:22:03', actor: 'admin', operation: 'backend'},
        {id: 1, at: '2026-12-27 11:03:11', actor: 'system', operation: 'baseline'},
      ], plan: {hour: 2, recipient: '', enabled: false}, files: []},
      protection: {
        Catalog: [{kind:'ip',url:'https://www.spamhaus.org/drop/drop_v4.json'}, {kind:'ads',url:'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt'}],
        Logging: true, Hits: {}, Events: [], Feeds: [],
      },
      services: {Running: false, Error: '', Leases: []},
      audit: [{at:'2026-12-27 13:22:03', username:'operator', ip:'192.0.2.3', action:'login', detail:'<img src=x>'}],
      packets: { available: true, skipped: 1, events: [
        { time: 3000, rule: '2', action: 'drop', chain: 'forward', source: '2001:db8::5', destination: '2001:db8::1', dport: 443, proto: 'tcp', in: 'eth0', out: 'eth1' },
        { time: 2000, rule: 'DEFAULT', action: 'accept', chain: 'input', source: '192.0.2.2', destination: '192.0.2.1', dport: 53, proto: 'udp', in: 'eth0' },
      ] },
      me: user, state: { paused: false, zoneDraft:{eth0:"LAN"}, rules: [], interfaces: [], revision: '1', allowlist: '::/0' },
      settings: {
        sessions: [
          {id:1,username:'admin',ip:'192.0.2.7',current:true,agent:'Chrome · Linux',
            created:Date.UTC(2026,11,28,10),expires:Date.UTC(2026,11,28,11)},
          {id:2,username:'operator',ip:'2001:db8::7',current:false,agent:'Firefox · Linux',
            created:Date.UTC(2026,11,28,10,10),expires:Date.UTC(2026,11,28,11,10)},
        ],
        users: [{id:1,username:'admin',role:'admin',totp_enabled:false},
          {id:2,username:'operator',role:'viewer',totp_enabled:true}],
        policy: { backend: 'auto', minutes: 10, attempts: 5, retention: 0 } },
      ipstatus: {Devices:{eth0:{State:100,DNS:['192.0.2.53','2001:db8::53']}},Neighbors:[{Index:2,Address:'192.0.2.3',MAC:'02:00:00:00:00:03',State:'REACHABLE'},{Index:2,Address:'2001:db8::3',State:'STALE'}]},
      uplinks: {Devices:{wan0:{State:30},wan1:{State:100,UUID:'external'}}},
      inventory: { Links: [{ Name: 'eth0', Type: 'device', Status:'down', MTU:1500, RX: 12, TX: 41, RXPackets: 3, TXPackets: 4, Owner: 'NetworkManager' }], Routes: [], Addresses: [] },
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
      if (op === 'login') {
        if (!req.postDataJSON().code)
          return route.fulfill({status:401,json:{error:'Masukkan kode 2FA'}});
        signedIn = true;
        return route.fulfill({json:{}});
      }
      if (op === 'packets') reads++;
      if (req.method() !== 'GET') writes++;
      if (op === 'network/preview' && req.method() === 'POST') networkPreviews++;
      let result = replies[op];
      if (op === 'diagnostic') {
        const q = req.postDataJSON();
        result = {status:'ok',text:'<img src=x> sample'};
        if (q.tool === 'services') result = {status:'ok',checks:{web:'ok',daemon:'ok',routing:'off'}};
        if (q.tool === 'health') result = {status:'ok',checks:{gateway:'ok',internet:'failed',dnsLookup:'ok',disk:'ok',ram:'ok',web:'ok',daemon:'ok',clock:'ok'},usage:{disk:38,ram:51}};
        if (q.tool === 'report') result = {status:'ok',text:'Firewall 404\ninternet: failed'};
        if (q.tool === 'restart') assert.fail('Cancelled restart was submitted');
        if (q.tool === 'tcp') assert.deepEqual(q,{tool:'tcp',family:'6',host:'2001:db8::10',port:'443'});
      }
      if (op === 'history/read') result = {version: 6, backend: req.postDataJSON().id === 2 ? 'iptables' : 'auto', rules: [], aliases: []};
      if (op === 'dashboard') {
        dashboardReads++;
        result = {
          time: Date.UTC(2026, 11, 27) + dashboardReads * 2000,
          ip: missing?null:{Time:dashboardReads*2000,Flowtables:true,Links:{eth0:{
            ipv4:{rx:{bytes:dashboardReads*100,packets:dashboardReads},tx:{bytes:0,packets:0}},
            ipv6:{rx:{bytes:dashboardReads*200,packets:dashboardReads},tx:{bytes:43,packets:1}}}}},
          memory: {used: 536870912, total: 1073741824}, disk: missing ? null : {used: 3221225472, total: 10737418240},
          cpu: 18.7, uptime: 104985, liveLog: !missing, links: [
            {name: 'eth0', rx: 23708022, tx: 12414533, in: [4,2,6,3,8,5,7,4][dashboardReads % 8] * 800000, out: [3,5,2,4,3][dashboardReads % 5] * 280000},
            {name: 'eth1', rx: 0, tx: 0, in: 0, out: 0},
          ],
        };
      }
      if (op === 'conntrack') {
        conntrackReads++;
        result = missing ? {available: false} : {available: true, limited: true, rows: [
          {family:'ipv6',proto: 'TCP', source: '[2001:db8::2]:48209', destination: '[2001:db8::1]:443', state: 'ESTABLISHED', ttl: 33},
          {family:'ipv4',proto: 'UDP', source: '192.0.2.2:45844', destination: '192.0.2.1:53', state: 'REPLIED', ttl: 24},
        ]};
      }
      if (op === 'ha') result = replies.ha || {Running:false};
      if (op === 'routing') result = replies.routing || {Version:'zebra version 10.3',Running:false,Routes:''};
      if (op === 'inspection') result = {Version:'Suricata 8.0.9',CPUs:2,AvailableMB:3100,Rules:24000,Events:[
        {Time:'2026-12-29 10:04',SID:2000001,Interface:'IDS eth0',Source:'192.0.2.4',Destination:'192.0.2.8',Action:'allowed',Message:'Test signature'}]};
      if (op === 'shaping') result = replies.shaping || {Modules:['sch_cake','ifb','sch_ingress','cls_matchall','act_mirred'],Active:[]};
      if (op === 'multiwan') result = {Links:[
        {Device:'wan0',Family:4,Checked:Date.UTC(2026,11,28),Active:true,Reachable:2,Total:2,Priority:10},
        {Device:'wan1',Family:4,Checked:Date.UTC(2026,11,28),Active:false,Reachable:1,Total:2,Priority:20},
      ],History:[{Time:Date.UTC(2026,11,28),Family:4,From:'wan1',To:'wan0',Reason:'failback'}]};
      if (op === 'geo/prepare') result = {countries:req.postDataJSON().countries, month:'2026-12', digest:'test', count:912};
      if (op === 'wg/new') result = {key: 'A'.repeat(43)+'='};
      if (op === 'wg/status') result = {stats:{
        phone:{handshake:Date.UTC(2026,11,28,10),rx:1340000,tx:52000},
        laptop:{handshake:0,rx:0,tx:0},
      }};
      if (op === 'wg/client') {
        const body = req.postDataJSON();
        assert.equal(body.server,'server');
        assert.equal(body.peer,'phone');
        assert.ok(body.password);
        // One pixel exercises image handling without a usable QR or private key.
        result = {profile:'mock client profile',
          qr:'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='};
      }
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
    async function visit(route) {
      // Wait for the media query listener after changing viewport size.
      await page.waitForFunction(() => {
        const menu = document.getElementById('menuToggle');
        const nav = document.getElementById('primaryNav');
        return menu.getClientRects().length
          ? nav.hidden === (menu.getAttribute('aria-expanded') !== 'true')
          : !nav.hidden;
      });
      if (await page.isVisible('#menuToggle') && !await page.isVisible('#primaryNav'))
        await page.click('#menuToggle');
      const link = page.locator('#primaryNav a[href="#/' + route + '"]');
      if (!await link.isVisible()) await page.click('[aria-controls="links-' + route.split('/')[0] + '"]');
      await link.click();
      await page.waitForSelector('#primaryNav a[aria-current][href="#/' + route + '"]', { state: 'attached' });
    }
    const snap = async (name, fullPage = false) => {
      if (process.env.FW404_SCREENSHOTS)
        await page.screenshot({path:path.join(process.env.FW404_SCREENSHOTS, name + '.png'), fullPage, animations:'disabled'});
    };
    const cachedDisplay = () => page.evaluate(() => JSON.parse(localStorage.getItem('firewall404.display')));
    const expectTheme = async theme => {
      await page.waitForFunction(value => document.documentElement.dataset.theme === value, theme);
      assert.equal(await page.locator('html').evaluate(el => getComputedStyle(el).colorScheme), theme);
    };
    await page.emulateMedia({colorScheme: 'dark'});
    await page.goto('https://panel.test/');
    await page.waitForSelector('#login');
    await expectTheme('dark');
    await page.setViewportSize({width:1366,height:820});
    await snap('login-dark');
    await page.emulateMedia({colorScheme:'light'});
    await expectTheme('light');
    for (const width of [1366,375,320]) {
      await page.setViewportSize({width,height:820});
      await checkWidth();
      await snap('login-' + width);
    }
    await page.selectOption('#loginLang', 'id');
    assert.deepEqual(await cachedDisplay(), ['id', 'auto']);
    await page.emulateMedia({colorScheme: 'light'});
    await expectTheme('light');
    await page.emulateMedia({colorScheme: 'dark'});
    await page.reload();
    await page.waitForSelector('#login');
    await expectTheme('dark');
    assert.equal(await page.inputValue('#loginLang'), 'id');
    await checkWidth();
    await snap('login-id-dark');
    await page.fill('#username','operator');
    await page.fill('#loginPassword','test-only');
    await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(() => document.activeElement.id),'reveal');
    await page.keyboard.press('Space');
    assert.equal(await page.getAttribute('#loginPassword','type'),'text');
    await page.click('#signIn');
    await page.waitForSelector('#loginError:not(:empty)');
    assert.equal(await page.evaluate(() => document.activeElement.id),'loginCode');
    assert.equal(await page.getAttribute('#loginPassword','type'),'password');
    await page.fill('#loginCode','000000');
    await page.setViewportSize({width:1366,height:820});
    await page.keyboard.press('Enter');
    await page.waitForSelector('#dashboard');
    assert.equal(await page.inputValue('#loginCode'),'');
    assert.equal(await page.inputValue('#loginPassword'),'');
    await page.waitForSelector('#identity strong');
    await expectTheme('light');
    assert.deepEqual(await cachedDisplay(), ['en', 'light']);
    await page.waitForURL('**/#/dashboard');
    assert.equal(await page.locator('#primaryNav a[href="#/dashboard"]').count(), 0);
    assert.equal(await page.getAttribute('#dashBtn','title'), 'Back to dashboard');
    await page.waitForSelector('#flowRows tr');
    await page.waitForSelector('#dashChart path.in', { state: 'attached' });
    assert.equal(await page.innerText('#ramValue'), '50.0%');
    assert.equal(await page.innerText('#diskValue'), '30.0%');
    assert.equal(await page.innerText('#cpuValue'), '18.7%');
    assert.match(await page.innerText('#flowStatus'), /Partial sample/);
    // Navigation is driven entirely by the authenticated role and the URL.
    await page.setViewportSize({width:1366,height:820});
    await page.focus('[aria-controls=links-system]');
    await page.keyboard.press('ArrowRight');
    await page.keyboard.press('ArrowDown');
    assert.equal(await page.evaluate(() => document.activeElement.hash), '#/interfaces/overview');
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('Escape');
    assert.equal(await page.evaluate(() => document.activeElement.getAttribute('aria-controls')), 'links-interfaces');
    await page.keyboard.press('ArrowRight');
    await page.keyboard.press('ArrowDown');
    await snap('desktop-menu');
    await page.keyboard.press('Enter');
    await page.waitForSelector('#rulesView:not([hidden])');
    await page.waitForURL('**/#/firewall/rules');
    assert.equal(await page.locator('a[href="#/firewall/nat"]').count(),0);
    await page.evaluate(() => { location.hash = '#/firewall/nat'; });
    await page.waitForURL('**/#/firewall/rules?type=nat');
    await page.reload();
    await page.waitForSelector('#rulesView:not([hidden]) h2:text-is("Rules & NAT")');
    assert.equal(await page.innerText('#crumbs strong'), 'Rules & NAT');
    assert.equal(await page.inputValue('#ruleTypeFilter'),'nat');
    assert.equal(await page.getAttribute('#firewallTabs [aria-current]','href'),'#/firewall/rules');
    await visit('help/docs');
    await page.waitForSelector('#docsView');
    assert.equal(await page.locator('#guideList a').count(),5);
    assert.ok(await page.locator('#docsView a, #aboutView a[target]').evaluateAll(links =>
      links.every(a => a.target === '_blank' && a.rel.includes('noopener') &&
        a.rel.includes('noreferrer') && a.href.startsWith('https://github.com/nz404/firewall404/'))));
    await page.reload();
    await page.waitForSelector('#docsView');
    await snap('help-docs');
    await page.setViewportSize({width:375,height:800});
    await checkWidth();
    await snap('help-docs-mobile');
    await page.setViewportSize({width:1366,height:820});
    await page.waitForSelector('#primaryNav:not([hidden])');
    await visit('firewall/rules');
    await page.waitForSelector('#rulesView:not([hidden])');
    await page.selectOption('#ruleTypeFilter','nat');
    await visit('help/about');
    await page.waitForSelector('#aboutView');
    await snap('about');
    await page.setViewportSize({width:375,height:800});
    await checkWidth();
    await snap('about-mobile');
    await page.setViewportSize({width:1366,height:820});
    assert.equal(await page.innerText('#aboutVersion'), 'v' + appVersion);
    await page.goBack();
    await page.waitForSelector('#rulesView:not([hidden]) h2:text-is("Rules & NAT")');
    assert.equal(await page.inputValue('#ruleTypeFilter'),'nat');
    await page.goForward();
    await page.waitForSelector('#aboutView');
    await page.focus('#dashBtn');
    await page.keyboard.press('Enter');
    await page.waitForSelector('#dashboard');
    await page.waitForSelector('#flowRows tr');
    assert.equal(new URL(page.url()).hash, '#/dashboard');
    assert.equal(writes,0);
    await page.fill('#flowFilter', '2001:db8');
    assert.equal(await page.locator('#flowRows tr').count(), 1);
    await page.fill('#flowFilter', '');
    await page.waitForFunction(() => document.querySelector('#dashChart path.in')?.getAttribute('d').includes('L'));
    assert.equal(await page.locator('#ipSummary .ipCard').count(),2);
    await page.waitForFunction(()=>document.querySelector('#ipSummary path.rx')?.getAttribute('d').includes('L'));
    assert.match(await page.innerText('#ipSummary'),/Offload/);
    await page.locator('#flowFilter').blur();
    // Capture multiple samples from the normal polling loop for README charts.
    if (process.env.FW404_SCREENSHOTS) await page.waitForTimeout(16000);
    for (const width of [320, 375, 768, 1024, 1152, 1366]) {
      await page.setViewportSize({width, height: 900});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, 'dashboard ' + width);
      await page.evaluate(()=>scrollTo(0,0));
      if (process.env.FW404_SCREENSHOTS && [375, 1366].includes(width))
        await page.screenshot({path: path.join(process.env.FW404_SCREENSHOTS, 'dashboard-' + width + '.png'), fullPage: true});
    }
    if (process.env.FW404_SCREENSHOTS) {
      user.theme = 'dark';
      await page.reload();
      await page.waitForSelector('html[data-theme=dark] #flowRows tr');
      await page.waitForTimeout(18000);
      await page.screenshot({path:path.join(process.env.FW404_SCREENSHOTS,'dashboard-dark.png'),fullPage:true});
      user.theme = 'light';
      await page.reload();
      await page.waitForSelector('html[data-theme=light] #flowRows tr');
      await page.waitForSelector('#dashChart path.in', {state:'attached'});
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
    assert.match(await page.innerText('#ipSummary'),/n\/a/);
    assert.equal(writes, 0);
    const originalState = replies.state;
    const baseRule = { enabled:true, family:'ipv4', proto:'tcp', in_if:'eth0', grp:'Edge', note:'' };
    replies.state = { ...originalState, backend:'nft', protectedPorts:[22,8443], ipForward:true,
      interfaces:['eth0'], counters:{1:{packets:87,bytes:9230}},
      aliases:[{name:'Office', sources:'192.0.2.0/24', sources6:'2001:db8::/48'}],
      rules:[
        {...baseRule, id:1, priority:1, type:'dnat', name:'Public web', dport:'443', dest_ip:'192.0.2.10', dest_port:'443'},
        {...baseRule, id:2, priority:2, type:'filter', name:'Maintenance', chain:'input', action:'accept',
          family:'both', source_alias:'Office', dport:'2222', starts:Date.now()+86400000},
        {...baseRule, id:3, priority:3, type:'filter', name:'Block legacy access', chain:'input', action:'drop', dport:'23'},
      ] };
    replies.live = {warnings:[],chains:[{backend:'nftables',family:'inet',table:'filter',name:'INPUT',
      hook:'input',priority:0,policy:'drop',rules:[{number:1,handle:4,packets:29,bytes:4400,
        expr:[{match:{left:{payload:{protocol:'tcp',field:'dport'}},op:'==',right:443}},{accept:null}]}]}]};
    async function firewallTab(name) {
      const selector = '#firewallTabs a[href="#/firewall/' + name + '"]';
      await page.click(selector);
      await page.waitForSelector(selector + '[aria-current=page]');
    }
    async function checkWidth() {
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), page.url());
    }
    await visit('firewall/rules');
    await page.waitForSelector('#list .ruleKind');
    assert.equal(await page.locator('#list li').count(),3);
    await snap('rules', true);
    await page.fill('#find','legacy');
    assert.equal(await page.locator('#list li').count(),1);
    await page.fill('#find','');
    await page.selectOption('#ruleTypeFilter','filter');
    assert.equal(await page.locator('#list .ruleKind').count(),2);
    await page.click('#add');
    assert.equal(await page.inputValue('#editor [name=type]'),'filter');
    await page.click('#cancel');
    await page.selectOption('#ruleTypeFilter','nat');
    assert.equal(await page.locator('#list li').count(),1);
    assert.match(await page.innerText('#list'),/192.0.2.10:443/);
    assert.equal(await page.locator('#list button[aria-label]').count(),0);
    await snap('nat');
    await page.click('#add');
    assert.equal(await page.inputValue('#editor [name=type]'),'dnat');
    await snap('nat-editor');
    await page.click('#cancel');
    await page.fill('#find','legacy');
    await page.click('#list .empty button');
    assert.equal(await page.inputValue('#ruleTypeFilter'),'all');
    assert.equal(await page.locator('#list .ruleKind').count(),3);
    assert.equal(await page.locator('a[href="#/firewall/schedules"]').count(),0);
    await page.evaluate(() => {location.hash='#/firewall/schedules';});
    await page.waitForSelector('#scheduledOnly[aria-pressed=true]');
    assert.equal(await page.isVisible('#ruleTypeFilter'),true);
    await page.selectOption('#ruleTypeFilter','filter');
    await page.reload();
    await page.waitForSelector('#list .planned');
    assert.equal(await page.inputValue('#ruleTypeFilter'),'filter');
    assert.equal(await page.getAttribute('#scheduledOnly','aria-pressed'),'true');
    assert.equal(await page.locator('#list .ruleKind').count(),1);
    assert.equal(await page.locator('#list .planned').count(),1);
    assert.match(await page.innerText('#list'),/Starts/);
    await snap('schedules');
    await page.setViewportSize({width:375,height:800});
    await checkWidth();
    await snap('scheduled-mobile');
    await page.setViewportSize({width:1366,height:820});
    await page.click('#scheduledOnly');
    assert.equal(await page.locator('#list .ruleKind').count(),2);
    await firewallTab('aliases');
    await page.reload();
    await page.waitForSelector('#aliasList li');
    assert.equal(await page.isVisible('#rulesView'),false);
    await snap('aliases');
    await page.click('#aliasList button:first-of-type');
    assert.equal(await page.inputValue('#aliasEditor [name=name]'),'Office');
    await page.click('#aliasEditor [type=reset]');
    await firewallTab('linux');
    await page.waitForSelector('.linuxRow');
    await snap('linux');
    await page.fill('#linuxSearch','9999');
    assert.equal(await page.locator('.linuxRow').count(),0);
    await page.fill('#linuxSearch','443');
    await page.click('.linuxRow summary');
    await page.setViewportSize({width:375,height:750});
    await checkWidth();
    await snap('linux-mobile');
    for (const tab of ['aliases','rules']) {
      await firewallTab(tab);
      await checkWidth();
      await snap(tab + '-mobile');
    }
    await page.selectOption('#ruleTypeFilter','nat');
    await checkWidth();
    await snap('nat-mobile');
    await page.selectOption('#ruleTypeFilter','all');
    await page.locator('#list').scrollIntoViewIfNeeded();
    await snap('rule-list-mobile');
    assert.equal(writes,0);
    replies.state = originalState;
    await page.setViewportSize({width:1366,height:820});
    await page.reload();
    await page.waitForSelector('#list .empty');
    const savedInventory = replies.inventory;
    const device = {Type:'device', Up:true, Status:'up', MTU:1500, RX:1942856, RXPackets:2284,
      TX:381650, TXPackets:812, Owner:'NetworkManager'};
    replies.inventory = {
      Managers:['NetworkManager'],
      Links:[
        {...device, Name:'eth0', Index:2, MAC:'02:00:00:00:00:01'},
        {...device, Name:'eth1', Status:'down', MAC:'02:00:00:00:00:02'},
        {...device, Name:'vlan20', Type:'vlan', Parent:'eth1', VLAN:20, Owner:'Firewall 404'},
        {...device, Name:'br-lab', Type:'bridge', Status:'down', Up:false, Owner:'Firewall 404'},
      ],
      Addresses:[
        {Step:{kind:'address',name:'eth1',cidr:'192.0.2.1/24'},Origin:'static',Locked:true},
        {Step:{kind:'address',name:'vlan20',cidr:'2001:db8:20::1/64'},Origin:'static'},
      ],
      Routes:[
        {Step:{kind:'route',name:'eth0',cidr:'0.0.0.0/0',gateway:'198.51.100.1',metric:100},Origin:'dhcp',Table:254,Locked:true},
        {Step:{kind:'route',name:'vlan20',cidr:'2001:db8:40::/64',gateway:'2001:db8:20::2',metric:20},Origin:'static',Table:254},
      ],
    };
    replies.state = {...originalState, protectedPorts:[22,8443], zones:{enabled:true,groups:[
      {name:'WAN',interfaces:['eth0']},{name:'LAN',interfaces:['eth1']},{name:'DMZ',interfaces:['vlan20']},
    ]}};
    await visit('interfaces/overview');
    await page.waitForSelector('#netList .inventoryDetail');
    assert.equal(await page.locator('#interfaceTabs a').count(), 5);
    assert.match(await page.innerText('#netList li:first-child'),/Zone · WAN/);
    assert.equal(await page.innerText('#netList li:first-child .badge'),'UP');
    assert.equal(await page.innerText('#netList li:nth-child(2) .badge'),'UP · down');
    async function interfaceTab(tab) {
      const selector = '#interfaceTabs a[href="#/interfaces/' + tab + '"]';
      await page.click(selector);
      await page.waitForSelector(selector + '[aria-current=page]');
      await page.waitForSelector(tab === 'zones' ? '#zonePanel select' : '#netList .inventoryDetail');
    }
    for (const width of [1366,375]) {
      await page.setViewportSize({width,height:850});
      for (const tab of ['overview','zones','ipv4','ipv6']) {
        await interfaceTab(tab);
        await checkWidth();
        await snap(tab + '-' + width);
        if (tab === 'ipv6') {
          assert.doesNotMatch(await page.innerText('#netList'),/192\.0\.2\./);
          assert.match(await page.innerText('#netList'),/2001:db8:20::1/);
          await page.click('#netList li:last-child button:first-child');
          assert.equal(await page.inputValue('#netFields [name=gateway]'),'2001:db8:20::2');
          await checkWidth();
          await page.click('#netClose');
        } else if (tab === 'ipv4') {
          assert.match(await page.innerText('#netList'),/192\.0\.2\.1/);
          assert.doesNotMatch(await page.innerText('#netList'),/2001:db8/);
          assert.equal(await page.locator('#netList li:first-child button').count(),0);
          await page.click('#netAdd button:first-child');
          assert.equal(await page.inputValue('#netFields [name=name]'),'');
          await page.selectOption('#netFields [name=name]','vlan20');
          await page.click('#netClose');
        } else if (tab === 'overview') {
          assert.equal(await page.locator('#interfaceTypes button').count(),0);
          await page.selectOption('#interfaceTarget',':new');
          await page.waitForSelector('#interfaceTypes [data-kind=modem]');
          assert.equal(await page.locator('#interfaceTypes button').count(),5);
          assert.match(await page.innerText('#interfaceTypes [data-kind=modem]'),/^\+ PPP\b/);
          await snap('new-interface-'+width);
          assert.equal(await page.isDisabled('#interfaceTypes [data-kind=pppoe]'),true);
          assert.match(await page.innerText('#netList'),/vlan20/);
          assert.equal(await page.locator('#netList li').count(),4);
          await page.click('#interfaceTypes [data-kind=bridge]');
          assert.match(await page.innerText('#netTitle'),/Bridge/);
          await page.fill('#netFields [name=name]','br-test');
          const bridgePreview=page.waitForRequest(r=>r.url().includes('network/preview'));
          await page.click('#netForm .primary');
          assert.deepEqual((await bridgePreview).postDataJSON().network.steps,[{kind:'bridge',name:'br-test'}]);
          await page.click('#netReview [value=cancel]');
          await page.click('#netClose');
          await page.selectOption('#interfaceTarget','vlan20');
          assert.equal(await page.locator('#interfaceTypes [data-kind=vlan]').count(),0);
          await page.click('#interfaceTypes [data-kind=address]');
          await page.fill('#netFields [name=cidr]','192.0.2.44/24');
          const ipPreview=page.waitForRequest(r=>r.url().includes('network/preview'));
          await page.click('#netForm .primary');
          assert.deepEqual((await ipPreview).postDataJSON().network.steps,[{kind:'address',name:'vlan20',cidr:'192.0.2.44/24'}]);
          await page.click('#netReview [value=cancel]');
          await page.selectOption('#interfaceTarget','eth1');
          assert.equal(await page.isVisible('#netForm'),false);
          assert.equal(await page.isDisabled('#interfaceTypes [data-kind=vlan]'),true);
          await page.check('#override');
          await page.click('#interfaceTypes [data-kind=vlan]');
          assert.match(await page.innerText('#netTitle'),/VLAN .*eth1/);
          assert.equal(await page.locator('#netFields [name=parent]').count(),0);
          await page.fill('#netFields [name=name]','vlan33');
          await page.fill('#netFields [name=vlan]','33');
          await snap('vlan-parent-'+width);
          const vlanPreview=page.waitForRequest(r=>r.url().includes('network/preview'));
          await page.click('#netForm .primary');
          assert.deepEqual((await vlanPreview).postDataJSON().network.steps,[{kind:'vlan',name:'vlan33',parent:'eth1',vlan:33}]);
          await page.click('#netReview [value=cancel]');
          await page.selectOption('#interfaceTarget','br-lab');
          assert.equal(await page.isChecked('#override'),false);
          assert.equal(await page.isVisible('#netForm'),false);
          await page.click('#interfaceTypes [data-kind=route]');
          assert.match(await page.innerText('#netTitle'),/Route .*br-lab/);
          await checkWidth();
          await page.click('#netClose');
        }
      }
    }
    replies.inventory.Addresses.push({Step:{name:'eth0',cidr:'192.0.2.10/24'},Origin:'DHCP'},
      {Step:{name:'eth0',cidr:'2001:db8::10/64'},Origin:'static'});
    replies.inventory.Routes.push({Step:{name:'eth0',cidr:'::/0',gateway:'fe80::1',metric:100},Table:254,Origin:'static'});
    replies.ipstatus.Ages={'2/192.0.2.10':123,'2/2001:db8::10':456};
    for (const key of ['ipv4','ipv6']) {
      await visit('status/'+key);
      await page.selectOption('#ipSelect','eth0');
      await page.waitForSelector('#flowRows tr');
      assert.equal(await page.locator('#flowRows tr').count(),1);
      assert.match(await page.innerText('#flowRows'),key==='ipv4'?/192\.0\.2/:/2001:db8/);
      await page.waitForFunction(k=>document.querySelector('#ipDetails').innerText.includes(k),key==='ipv4'?'ARP':'NDP');
      const info=await page.innerText('#ipDetails');
      assert.match(info,key==='ipv4'?/192\.0\.2\.53/:/2001:db8::53/);
      assert.doesNotMatch(info,key==='ipv4'?/2001:db8/:/192\.0\.2/);
      await checkWidth();
      await page.waitForSelector('#ipSummary h3');
      assert.match(info,key==='ipv4'?/123 s/:/456 s/);
      await page.evaluate(()=>scrollTo(0,0));
      await snap('status-'+key+'-mobile',true);
    }
    await page.evaluate(() => {location.hash='#/interfaces/vlan-bridge';});
    await page.waitForURL('**/#/interfaces/overview');
    await page.reload();
    await page.waitForSelector('#interfaceTabs a[aria-current][href="#/interfaces/overview"]');
    await page.waitForSelector('#netList li');
    assert.equal(await page.isChecked('#override'),false);
    assert.equal(networkPreviews,6); // Bridge, IP and VLAN on desktop and mobile.
    assert.equal(writes-networkPreviews,0);
    replies.inventory = savedInventory;
    replies.state = originalState;
    await page.setViewportSize({width:1366,height:820});
    await page.waitForSelector('#primaryNav:not([hidden])');
    await visit('firewall/rules');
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
    // Simulate a later patch to exercise both directions within the approved series.
    user.appVersion = '2.2.1';
    await visit('system/general');
    await page.waitForSelector('#appVersion:not(:empty)');
    const settingsWrites = writes;
    async function systemTab(slug) {
      const selector = '#systemTabs a[href="#/system/' + slug + '"]';
      await page.click(selector);
      await page.waitForSelector(selector + '[aria-current=page]');
      assert.equal(await page.innerText('#crumbs strong'), await page.innerText(selector));
    }
    assert.equal(await page.locator('#systemTabs a').count(),9);
    await systemTab('update');
    await page.click('#software button');
    await page.waitForSelector('#softwareTarget');
    assert.equal(await page.innerText('#softwareInstall'),'Upgrade');
    await page.selectOption('#softwareTarget','2.2.0');
    assert.equal(await page.innerText('#softwareInstall'),'Downgrade');
    await page.click('#softwareInstall');
    await page.waitForSelector('#auth [name=password]');
    await page.click('#abort');
    assert.equal(writes,settingsWrites + 1);
    user.appVersion = appVersion;
    replies['software/check'].versions = ['2.2.3'];
    await systemTab('general');
    await page.fill('#passwordChange [name=newPassword]','temporary');
    await systemTab('users');
    assert.equal(await page.inputValue('#passwordChange [name=newPassword]'),'');
    assert.equal(await page.locator('#userList li:first-child button').count(),0);
    assert.equal(await page.locator('#userList li:last-child button').count(),3);
    await page.fill('#newUser [name=newPassword]','temporary');
    await systemTab('security');
    assert.equal(await page.inputValue('#newUser [name=newPassword]'),'');
    await systemTab('notifications');
    await page.locator('#notifications [data-provider=telegram] input').first().fill('temporary');
    await systemTab('policy');
    assert.equal(await page.locator('#notifications input').first().inputValue(),'');
    for (const width of [1366,375]) {
      await page.setViewportSize({width,height:910});
      for (const slug of ['users','security','sessions','notifications','policy','update','advanced','general']) {
        await systemTab(slug);
        await checkWidth();
        assert.equal(await page.locator('#panes > section:visible').count(),1);
        await snap('system-' + slug + '-' + width, true);
      }
    }
    await systemTab('backup');
    await page.waitForSelector('#historyView #historyTo option',{state:'attached'});
    assert.equal(await page.isVisible('#rulesView'),false);
    assert.equal(await page.isVisible('#historyView #backups'),true);
    await page.reload();
    await page.waitForSelector('#historyView #historyTo option',{state:'attached'});
    await page.click('#compareHistory');
    await page.waitForSelector('#historyDiff');
    const contrast = await page.locator('#historyDiff').evaluate(node => {
      const luminance = color => color.match(/\d+/g).slice(0,3).reduce((sum, component, i) => {
        const c = Number(component) / 255;
        return sum + [0.2126,0.7152,0.0722][i] * (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
      },0);
      const style = getComputedStyle(node);
      const text = luminance(style.color), background = luminance(style.backgroundColor);
      return (Math.max(text,background) + 0.05) / (Math.min(text,background) + 0.05);
    });
    assert.ok(contrast >= 4.5, 'History diff contrast ' + contrast);
    await checkWidth();
    await snap('system-backup-375');
    await page.setViewportSize({width:1366,height:910});
    await snap('system-backup-1366');
    await systemTab('general');
    await page.waitForSelector('#appVersion:not(:empty)');
    assert.equal(await page.locator('#rulesView #historyPanel').count(),1);
    assert.equal(await page.locator('#rulesView #backups').count(),1);
    assert.equal(writes,settingsWrites + 3); // One catalog check and two history reads.
    await systemTab('security');
    replies['2fa/setup'] = {
      secret:'mock-enrollment',
      qr:'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
    };
    await page.click('#setup');
    await page.fill('#auth [name=password]','12345678');
    await page.click('#auth .primary');
    await page.waitForSelector('#manual:not(:empty)');
    await page.fill('#codeLabel input','000000');
    await systemTab('general');
    assert.equal(await page.getAttribute('#qr','src'),null);
    assert.equal(await page.textContent('#manual'),'');
    assert.equal(await page.inputValue('#codeLabel input'),'');
    assert.equal(await page.isVisible('#enroll'),false);
    const themeSelect = '#preferences [name=theme]';
    assert.equal(await page.textContent(themeSelect + ' [value=auto]'), 'Auto (follow system)');
    await page.selectOption(themeSelect, 'auto');
    await page.click('#preferences button');
    await expectTheme('dark');
    assert.equal(user.theme, 'auto');
    await page.reload();
    await page.waitForSelector('#identity strong');
    await visit('system/general');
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
      assert.equal((await page.innerText('[aria-controls=links-system]')).trim(), lang === 'id' ? 'Sistem' : 'System');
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
    await visit('interfaces/overview');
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
    await visit('interfaces/zones');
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
    await visit('services/ha');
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
    assert.equal(await page.locator('#serviceTabs a').count(),5);
    replies.state.zones.ha = {device:'eth0',vip:'192.0.2.254',link:'sync0',local:'10.40.0.1',
      peer:'10.40.0.2',witness:'10.40.0.3',vrid:44};
    replies.ha = {Running:true, Active:true, Owner:'10.40.0.1', WitnessOnline:true,
      PeerSeen:true, SamePolicy:true, PeerReady:true, Master:true};
    await page.click('#netRefresh');
    await page.waitForSelector('.haMetrics dd');
    assert.equal(await page.locator('.haMetrics dd').count(),6);
    assert.ok(await ha.locator('select').isDisabled());
    await checkWidth();
    await snap('ha-active-mobile');
    delete replies.state.zones.ha;
    delete replies.ha;
    replies.routing = {Version:'', Running:false, Routes:''};
    await visit('services/routing');
    await page.waitForSelector('#serviceTabs a[href="#/services/routing"] small');
    assert.equal(await page.innerText('#links-services a[href="#/services/routing"] small'),'Unavailable');
    replies.routing = {Version:'zebra version 10.3',Running:false,Routes:'192.0.2.0/24 via 198.51.100.1'};
    await page.click('#netRefresh');
    await page.waitForSelector('#routingPanel pre[tabindex="0"]');
    assert.equal(await page.locator('#serviceTabs a[href="#/services/routing"] small').count(),0);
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
    await visit('services/inspection');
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
    await visit('firewall/shaping');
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
    replies.state.zones.shaping = [{device:'wan0',upload:12000,download:52000,fair:true}];
    replies.shaping = {Modules:['sch_cake','ifb'],Missing:['cls_matchall'],Active:['wan0']};
    await page.click('#netRefresh');
    await shape.getByText('Upload 12,000 kbit/s').waitFor();
    await firstWAN.locator('input[type=number]').first().fill('15000');
    await shape.getByText('Refresh status').click();
    await shape.getByText('Upload 12,000 kbit/s').waitFor();
    assert.equal(await firstWAN.locator('input[type=number]').first().inputValue(),'15000');
    assert.match(await shape.innerText(),/cls_matchall/);
    await checkWidth();
    await snap('cake-active-mobile');
    delete replies.shaping;
    delete replies.state.zones.shaping;
    await visit('interfaces/ipv6');
    const uplink = page.locator('#uplinkPanel');
    await uplink.locator('form').waitFor();
    assert.equal(await uplink.locator('[name=address]').isVisible(),false);
    await uplink.locator('[name=mode]').selectOption('dhcp');
    await uplink.locator('[name=pd]').fill('56');
    const v6Preview=page.waitForRequest(r=>r.url().includes('network/preview'));
    await uplink.locator('.primary').click();
    const v6Body=(await v6Preview).postDataJSON().network.uplink;
    assert.equal(v6Body.ip.family,'ipv6');
    assert.equal(v6Body.ip.pd,56);
    assert.deepEqual(v6Body.profile,{device:'wan0'});
    await page.click('#netReview [value=cancel]');
    await visit('interfaces/ipv4');
    await uplink.locator('option[value=PPPoE]').waitFor({state:'attached'});
    assert.equal(await uplink.locator('option[value=PPPoE]').isDisabled(),true);
    await uplink.locator('[name=mode]').selectOption('static');
    assert.equal(await uplink.locator('[name=pd]').isVisible(),false);
    await uplink.locator('[name=address]').fill('192.0.2.20/24');
    await uplink.locator('[name=gateway]').fill('192.0.2.1');
    await uplink.locator('summary').first().click();
    await uplink.locator('[name=dns]').fill('192.0.2.1');
    for (const width of [1366,390]) {
      await page.setViewportSize({width,height:900});
      assert.ok(await uplink.evaluate(e=>e.scrollWidth<=e.clientWidth+1));
      await page.evaluate(()=>scrollTo(0,0));
      await snap('ipv4-editor-'+width,true);
    }
    const previewWAN = page.waitForRequest(r=>r.url().includes('network/preview'));
    await uplink.locator('.primary').click();
    const profile = (await previewWAN).postDataJSON().network.uplink.ip;
    assert.equal(profile.family,'ipv4');
    assert.equal(profile.address,'192.0.2.20/24');
    assert.equal(profile.ipv6,undefined);
    assert.equal(profile.pd,undefined);
    await page.click('#netReview [value=cancel]');
    await uplink.locator('select').first().selectOption('wan1');
    assert.equal(await uplink.locator('form').count(),0);
    replies.uplinks.PPP=true;
    replies.uplinks.L2TP=true;
    replies.uplinks.PPTP=true;
    replies.uplinks.Modem=true;
    replies.uplinks.IPsec=true;
    await visit('interfaces/overview');
    await page.selectOption('#interfaceTarget',':new');
    await page.waitForSelector('#interfaceTypes [data-kind=l2tp]:enabled');
    await snap('interface-create');
    await page.click('#interfaceTypes [data-kind=l2tp]');
    await page.waitForSelector('#zoneReview');
    assert.match(await page.innerText('#zonePanel'),/L2TP .*fwppp0/);
    await page.click('#zonePanel > button:first-child');
    replies.state.zones.groups[1].interfaces.push('fwppp0');
    await page.click('#netRefresh');
    await page.waitForSelector('#interfaceTarget option[value=fwppp0]',{state:'attached'});
    await page.selectOption('#interfaceTarget',':new');
    for (const type of ['pppoe','l2tp','pptp','modem']) {
      await page.click('#interfaceTypes [data-kind='+type+']');
      assert.equal(await uplink.locator('[name=pppMode]').inputValue(), type);
      assert.equal(await uplink.locator('select').first().inputValue(),'fwppp0');
    }
    await visit('interfaces/ipv4');
    replies.inventory.Links.push({Name:'ispbase',Type:'device',Owner:'external',Up:true});
    replies.state.zones.groups[1].interfaces.push('ispbase');
    replies.inventory.Links.push({Name:'isp404',Type:'vlan',Owner:'Firewall 404',Up:true});
    await page.click('#netRefresh');
    await uplink.locator('select').first().selectOption('fwppp0');
    await uplink.locator('[name=parent]').selectOption('isp404');
    await uplink.locator('[name=user]').fill('subscriber');
    await uplink.locator('[name=ispPassword]').fill('example-isp-secret');
    assert.equal(await uplink.locator('[name=address]').count(),0);
    const previewPPP=page.waitForRequest(r=>r.url().includes('network/preview'));
    await uplink.locator('.primary').click();
    const previewBody=(await previewPPP).postDataJSON();
    assert.equal(previewBody.network.uplink.profile.parent,'isp404');
    assert.equal(previewBody.network.uplink.profile.mode,'pppoe');
    assert.equal(previewBody.network.uplink.replaceSecret,true);
    assert.ok(!JSON.stringify(previewBody).includes('example-isp-secret'));
    assert.equal(await uplink.locator('[name=ispPassword]').inputValue(),'');
    await page.click('#netReview [value=cancel]');
    await uplink.locator('[name=pppMode]').selectOption('l2tp');
    await uplink.locator('[name=parent]').selectOption('ispbase');
    await uplink.locator('[name=server]').fill('198.51.100.1');
    await uplink.locator('[name=user]').fill('subscriber');
    await uplink.locator('[name=ispPassword]').fill('example-isp-secret');
    assert.equal(await uplink.locator('[name=ac]').isVisible(),false);
    assert.equal(await uplink.locator('[name=ispPSK]').isVisible(),false);
    await uplink.locator('[name=ipsec]').check();
    await uplink.locator('[name=ispPSK]').fill('example-psk-secret');
    const reviewL2=page.waitForRequest(r=>r.url().includes('network/preview'));
    await uplink.locator('.primary').click();
    const l2=(await reviewL2).postDataJSON();
    assert.equal(l2.network.uplink.profile.mode,'l2tp');
    assert.equal(l2.network.uplink.profile.ipsec,true);
    assert.ok(!JSON.stringify(l2).includes('secret'));
    assert.equal(await uplink.locator('[name=ispPSK]').inputValue(),'');
    await page.click('#netReview [value=cancel]');
    await uplink.locator('[name=pppMode]').selectOption('pptp');
    await uplink.getByText(/PPTP is insecure even with MPPE/).waitFor();
    const risk=uplink.locator('[name=acceptPPTP]');
    assert.equal(await risk.isChecked(),false);
    assert.equal(await risk.evaluate(e=>e.validity.valueMissing),true);
    assert.equal(await uplink.locator('[name=ipsec]').isVisible(),false);
    assert.equal(await uplink.locator('[name=ispPSK]').isVisible(),false);
    await uplink.locator('[name=parent]').selectOption('ispbase');
    await uplink.locator('[name=server]').fill('198.51.100.1');
    await uplink.locator('[name=user]').fill('legacy');
    await uplink.locator('[name=ispPassword]').fill('example-isp-secret');
    await risk.check();
    const reviewPT=page.waitForRequest(r=>r.url().includes('network/preview'));
    await uplink.locator('.primary').click();
    const pt=(await reviewPT).postDataJSON().network.uplink;
    assert.equal(pt.profile.mode,'pptp');
    assert.equal(pt.acceptPPTP,true);
    assert.equal(pt.profile.ipsec,false);
    assert.equal(pt.secret,undefined);
    assert.equal(await uplink.locator('[name=ispPassword]').inputValue(),'');
    await page.click('#netReview [value=cancel]');
    await uplink.locator('[name=pppMode]').selectOption('modem');
    assert.equal(await uplink.locator('[name=parent]').isVisible(),false);
    assert.equal(await uplink.locator('[name=server]').isVisible(),false);
    await uplink.locator('[name=serial]').fill('/dev/ttyUSB2');
    await uplink.locator('[name=apn]').fill('isp.lab');
    const sim=uplink.locator('[name=simPIN]');
    await sim.fill('123');
    assert.equal(await sim.evaluate(e=>e.validity.patternMismatch),true);
    await sim.fill('632819');
    const reviewModem=page.waitForRequest(r=>r.url().includes('network/preview'));
    await uplink.locator('.primary').click();
    const modem=(await reviewModem).postDataJSON().network.uplink;
    assert.equal(modem.profile.mode,'modem');
    assert.equal(modem.profile.dial,'*99#');
    assert.equal(modem.profile.serial,'/dev/ttyUSB2');
    assert.equal(modem.replaceSecret,true);
    assert.equal(JSON.stringify(modem).includes('632819'),false);
    assert.equal(await sim.inputValue(),'');
    await page.click('#netReview [value=cancel]');
    replies.inventory.Links.splice(-2);
    replies.state.zones.groups[1].interfaces.splice(-2);
    replies.uplinks.Profiles = [{ID:'owned',Online:true,Profile:{mode:'dhcp',device:'wan0',metric:100}}];
    replies.uplinks.Devices.wan0 = {State:100,UUID:'owned',IP:['192.0.2.50/24'],DNS:['192.0.2.1']};
    await page.click('#netRefresh');
    await uplink.locator('select').first().selectOption('wan0');
    await uplink.getByText('192.0.2.50/24').waitFor();
    await visit('interfaces/overview');
    await page.selectOption('#interfaceTarget','wan0');
    await uplink.getByRole('button',{name:'Reconnect',exact:true}).waitFor();
    await uplink.getByRole('button',{name:'Disconnect',exact:true}).click();
    await page.click('#netReview [value=cancel]');
    await visit('interfaces/multi-wan');
    const wan = page.locator('#wanPanel');
    assert.equal(await wan.locator('.actions .badge').count(),2);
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
    await visit('firewall/geoip');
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
    replies.state.zones.geoip = {zone:'WAN',direction:'out',countries:'ID,JP',month:'2025-01',count:8250};
    await page.click('#netRefresh');
    await page.waitForSelector('.geoSummary');
    assert.match(await geo.innerText(),/older release/);
    assert.match(await geo.innerText(),/Outbound/);
    assert.equal(await geo.locator('a[href="https://db-ip.com/"]').count(),1);
    await checkWidth();
    await snap('geoip-active-mobile');
    delete replies.state.zones.geoip;
    await visit('vpn/wireguard');
    const vpn = page.locator('#wgPanel');
    await vpn.getByText('No servers in the draft.').waitFor();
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
    await vpn.getByText('Delete peer',{exact:true}).click();
    assert.equal(await vpn.locator('.wgPeer').count(),0);
    await vpn.getByText('Delete server',{exact:true}).click();
    assert.equal(await vpn.locator('.wgServer').count(),0);
    replies.state.zones.wireguard = [
      {key:'server',name:'wg404a',enabled:true,port:51820,ipv4:'10.88.0.1/24',ipv6:'fd88::1/64',
       endpoint:'vpn.example.org',peers:[
        {key:'phone',name:'Phone',enabled:true,ipv4:'10.88.0.2',ipv6:'fd88::2'},
        {key:'laptop',name:'Laptop',enabled:true,ipv4:'10.88.0.3'},
        {key:'tablet',name:'Tablet',enabled:false,ipv4:'10.88.0.4'},
       ]},
      {key:'lab',name:'wg404b',enabled:false,port:51821,peers:[]},
    ];
    await page.reload();
    await vpn.getByText('No peers yet.').waitFor();
    const report = vpn.locator('.wgReport');
    assert.equal(await report.locator('table').count(),2);
    assert.equal(await report.locator('td button').count(),2);
    assert.match(await report.innerText(),/1,340,000 B/);
    assert.match(await report.innerText(),/Never/);
    assert.equal(await report.locator('tr').filter({hasText:'Tablet'}).locator('button').count(),0);
    for (const width of [1366,768,375]) {
      await page.setViewportSize({width,height:900});
      await checkWidth();
      await snap('vpn-status-' + width);
    }
    await vpn.getByPlaceholder('Phone').first().fill('Draft phone');
    await report.getByText('Refresh status').click();
    await report.getByText('No peers yet.').waitFor();
    assert.equal(await vpn.getByPlaceholder('Phone').first().inputValue(),'Draft phone');
    assert.equal(await report.locator('td strong').first().innerText(),'Phone');
    const exportClient = report.getByRole('button',{name:'Config and QR · wg404a · Phone'});
    await exportClient.click();
    await page.waitForSelector('#auth [name=password]');
    await page.click('#abort');
    assert.equal(await page.locator('.wgExport').count(),0);
    async function openClient() {
      await exportClient.click();
      await page.fill('#auth [name=password]','12345678');
      await page.click('#auth .primary');
      await page.waitForSelector('.wgExport[open]');
      await page.waitForFunction(() => document.querySelector('.wgExport img')?.naturalWidth === 1);
      assert.equal(await page.getAttribute('.wgExport a','download'),'wg404.conf');
      assert.match(await page.getAttribute('.wgExport a','href'),/^blob:/);
      assert.doesNotMatch(await page.innerText('body'),/mock client profile/);
      assert.ok(await page.locator('.wgExport').evaluate(d => d.scrollWidth <= d.clientWidth));
    }
    await openClient();
    await page.keyboard.press('Escape');
    await page.waitForSelector('.wgExport',{state:'detached'});
    await openClient();
    await page.click('.wgExport button');
    await page.waitForSelector('.wgExport',{state:'detached'});
    await page.clock.install();
    await openClient();
    await page.clock.fastForward(55000);
    assert.equal(await page.isVisible('.wgExport'),true);
    await page.clock.fastForward(6000);
    await page.waitForSelector('.wgExport',{state:'detached'});
    await openClient();
    await page.evaluate(() => { location.hash = '#/dashboard'; });
    await page.waitForSelector('.wgExport',{state:'detached'});
    await page.waitForSelector('#dashboard');
    assert.equal(zoneWrites,1);
    const vpnTheme = user.theme;
    user.lang = 'id';
    user.theme = 'dark';
    await visit('vpn/wireguard');
    await page.waitForSelector('html[lang=id][data-theme=dark] .wgReport td');
    await checkWidth();
    assert.match(await report.innerText(),/Belum pernah/);
    await snap('vpn-status-dark-id');
    user.lang = 'en';
    user.theme = vpnTheme;
    delete replies.state.zones.wireguard;
    await visit('firewall/protection');
    await page.waitForSelector('#protectReview');
    for (const id of ['ip','lan','dmz']) assert.equal(await page.inputValue('#protect-' + id), 'off');
    assert.equal(await page.locator('#protectionPanel input:checked').count(), 0);
    assert.equal(await page.locator('#firewallTabs a').count(),6);
    assert.equal(await page.getAttribute('#firewallTabs [aria-current]','href'),'#/firewall/protection');
    const extraControls = page.locator('#protectionPanel .protectToggle input').first();
    assert.ok(await extraControls.isDisabled());
    await page.selectOption('#protect-lan','monitor');
    assert.ok(await extraControls.isDisabled());
    await page.selectOption('#protect-lan','block');
    assert.ok(await extraControls.isEnabled());
    await page.selectOption('#protect-dmz','monitor');
    await checkWidth();
    await snap('dns-controls-mobile');
    await page.selectOption('#protect-lan','off');
    await page.selectOption('#protect-dmz','off');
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
    assert.equal(await page.locator('.protectTable').count(),2);
    assert.equal(await page.locator('.protectTable tbody tr').first().locator('td').nth(2).innerText(),'128');
    assert.equal(await page.getAttribute('.protectItem button','aria-label'),'Allow · 198.51.100.30');
    await page.selectOption('#protect-dmz','monitor');
    replies.protection.Logging = false;
    replies.protection.Events.push({Client:'2001:db8::9',Target:'<img src=x>',Action:'monitor',Source:'dot',Time:Date.now()});
    await page.click('.protectHeading button');
    await page.getByText(/NFLOG unavailable/).waitFor();
    assert.equal(await page.inputValue('#protect-dmz'),'monitor');
    assert.equal(await page.locator('.protectItem button').count(),1);
    assert.equal(await page.locator('.protectItem img').count(),0);
    assert.match(await page.innerText('#protectionPanel'),/<img src=x>/);
    replies.protection.Logging = true;
    replies.protection.Events.pop();
    await page.click('.protectHeading button');
    await page.getByText(/NFLOG unavailable/).waitFor({state:'hidden'});
    await page.selectOption('#protect-dmz','off');
    await page.setViewportSize({width:375,height:900});
    await checkWidth();
    await page.click('.protectTop button');
    assert.ok(await page.locator('.protectHeading h3').evaluate(node => node === document.activeElement));
    await checkWidth();
    await snap('matches-mobile');
    await page.setViewportSize({width:1366,height:900});
    await checkWidth();
    if (process.env.FW404_SCREENSHOTS)
      await page.screenshot({path: path.join(process.env.FW404_SCREENSHOTS,'protection-status.png'), fullPage:true});
    await page.click('#protectionPanel .protectItem button');
    await page.waitForSelector('#netReview');
    await page.click('#netReview [value=cancel]');
    assert.equal(zoneWrites,1);
    const protectionTheme = user.theme;
    user.lang = 'id';
    user.theme = 'dark';
    await page.setViewportSize({width:375,height:900});
    await page.reload();
    await page.waitForSelector('html[lang=id][data-theme=dark] .protectItem button');
    await page.click('.protectTop button');
    await checkWidth();
    assert.equal(await page.innerText('.protectItem button'),'Izinkan');
    await snap('matches-dark-id');
    user.lang = 'en';
    user.theme = protectionTheme;
    await page.setViewportSize({width:1366,height:900});
    delete replies.state.zones.protection;
    replies.protection.Events=[];
    replies.protection.Feeds=[];
    await page.click('#netRefresh');
    await page.waitForSelector('#protectionPanel .protectItem button',{state:'hidden'});
    replies.services = {Running:true, Error:'', Leases:[
      {Device:'eth0', IP:'192.0.2.112', MAC:'02:00:00:00:00:01', Host:'workstation', Expires:1800000000},
    ]};
    await visit('services/dhcp');
    await page.waitForSelector('.leaseList td');
    assert.equal(await page.locator('.leaseList td').count(),5);
    assert.equal(await page.isVisible('#dnsForwarders'),false);
    assert.equal(await page.locator('.serviceScope').count(), 1);
    assert.equal(await page.locator('.serviceScope :checked').count(), 0);
    await page.locator('.serviceScope input[type=checkbox]').nth(0).check();
    await page.locator('.serviceScope input[type=checkbox]').nth(1).check();
    for (const [index,value] of ['192.0.2.100','192.0.2.120','192.0.2.1','192.0.2.1','02:00:00:00:00:01=192.0.2.20'].entries())
      await page.locator('.serviceScope .linuxInputs input').nth(index).fill(value);
    const serviceWrites = writes;
    await page.click('#serviceTabs a[href="#/services/dns"]');
    await page.waitForSelector('#dnsForwarders');
    assert.equal(await page.isVisible('.leaseList'),false);
    assert.equal(await page.isVisible('.serviceScope .linuxInputs'),false);
    await page.fill('#dnsForwarders input','198.51.100.1');
    await page.locator('.resolverFields input').last().fill('test.home=192.0.2.20');
    for (const width of [375,1366]) {
      await page.setViewportSize({width,height:920});
      await checkWidth();
      await snap('dns-' + width);
    }
    await page.goBack();
    await page.waitForSelector('.leaseList td');
    assert.equal(await page.locator('.serviceScope .linuxInputs input').first().inputValue(),'192.0.2.100');
    await page.goForward();
    await page.waitForSelector('#dnsForwarders');
    assert.equal(await page.inputValue('#dnsForwarders input'),'198.51.100.1');
    await visit('services/dhcp');
    await page.waitForSelector('.leaseList td');
    assert.equal(writes,serviceWrites);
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
    replies.services = {Running:false, Error:'dnsmasq unavailable. Run sudo firewall404-activate --modules (4)',Leases:[]};
    await page.click('#netRefresh');
    await page.waitForSelector('#serviceTabs a[href="#/services/dns"] small');
    assert.equal(await page.innerText('#serviceTabs a[href="#/services/dhcp"] small'),'Unavailable');
    replies.services = {Running:true,Error:'',Leases:[]};
    await page.click('#serviceTabs a[href="#/services/dns"]');
    await page.reload();
    await page.waitForSelector('#dnsForwarders');
    assert.equal(await page.innerText('#crumbs strong'),'DNS');
    assert.equal(await page.locator('#serviceTabs small').count(),0);
    const previousTheme = user.theme;
    user.lang = 'id';
    user.theme = 'dark';
    await page.reload();
    await page.waitForSelector('html[lang=id][data-theme=dark] #dnsForwarders');
    assert.equal(await page.innerText('#serviceReview'),'Tinjau DHCP & DNS');
    await page.setViewportSize({width:375,height:900});
    await checkWidth();
    await snap('dns-dark-id');
    user.lang = 'en';
    user.theme = previousTheme;
    await page.setViewportSize({width:1366,height:920});
    await page.waitForSelector('#primaryNav:not([hidden])');
    await visit('firewall/rules');
    page.once('dialog', dialog => dialog.dismiss());
    await page.setInputFiles('#restore', { name: 'backup.json', mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify({version: 4, rules: [], aliases: [], network: {allow:'::/0'}})) });
    await page.waitForSelector('#netReview');
    await page.click('#netReview [value=cancel]');
    replies.state.interfaces = ['eth0', 'eth1'];
    replies.state.zones = { enabled: true, groups: [{name: 'WAN', interfaces: ['eth0']}] };
    await visit('firewall/rules');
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
    const metricsBefore = dashboardReads;
    await visit('status/connections');
    await page.waitForSelector('#flowRows tr');
    assert.equal(await page.isVisible('#dashMetrics'), false);
    assert.equal(await page.isVisible('#dashMiddle'), false);
    assert.equal(dashboardReads, metricsBefore);
    await snap('connections');
    const flowsBefore = conntrackReads;
    await page.click('#statusTabs a[href="#/status/health"]');
    await page.waitForSelector('#dashServices .active');
    assert.equal(conntrackReads, flowsBefore);
    assert.equal(await page.isVisible('#dashConnections'), false);
    await snap('health');
    await visit('status/audit');
    await page.waitForSelector('#audit tr');
    await page.reload();
    await page.waitForSelector('#audit tr');
    assert.equal(await page.innerText('#audit td:last-child'), '<img src=x>');
    assert.equal(await page.locator('#audit img').count(), 0);
    await page.fill('#auditFilter', 'no-match');
    assert.equal(await page.locator('#audit tr:visible').count(), 0);
    await page.fill('#auditFilter', 'Operator');
    await page.click('#auditRefresh');
    await page.waitForSelector('#audit tr:visible');
    assert.equal(await page.isVisible('#rulesView'), false);
    await snap('audit');
    await page.setViewportSize({width: 375,height: 820});
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    await snap('audit-mobile');
    const before = writes;
    await visit('status/live-log');
    await page.waitForSelector('#packetRows tr');
    await page.click('#packetPause');
    assert.equal(await page.isVisible('#rulesView'), false);
    assert.equal(await page.isVisible('#dashboard'), false);
    await snap('live-mobile');
    const paused = reads;
    await page.waitForTimeout(1200);
    assert.equal(reads, paused);
    assert.equal(await page.innerText('#packetPause'), 'Resume');
    for (const width of [375, 1024, 1366]) {
      await page.setViewportSize({ width, height: 800 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    }
    await snap('live-log');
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
    await visit('status/live-log');
    await page.selectOption('#packetVerdict', 'accept');
    await page.selectOption('#packetProto', 'udp');
    await page.click('#packetRows button');
    await page.waitForSelector('#zonePanel .zoneRow');
    assert.equal(await page.inputValue('#zonePanel .zoneRow input[placeholder="IP / CIDR"]'), '192.0.2.2');
    assert.equal(await page.locator('#zonePanel .zoneRow select').nth(2).inputValue(), 'drop');
    assert.equal(writes, before);
    await visit('diagnostics/probes');
    await page.selectOption('#diagnosticPanel [name=tool]','tcp');
    await page.selectOption('#diagnosticPanel [name=family]','6');
    await page.fill('#diagnosticPanel [name=host]','2001:db8::10');
    await page.fill('#diagnosticPanel [name=port]','443');
    await snap('diagnostics-probes');
    await page.click('#diagnosticPanel .primary');
    await page.waitForSelector('#diagnosticPanel pre');
    assert.equal(await page.locator('#diagnosticPanel img').count(),0);
    assert.match(await page.innerText('#diagnosticPanel pre'),/<img/);
    await visit('diagnostics/services');
    await page.click('#diagnosticPanel .primary');
    await page.locator('#diagnosticPanel td button').first().click();
    await page.waitForSelector('#auth [name=password]');
    await page.click('#abort');
    await visit('diagnostics/health');
    await page.click('#diagnosticPanel .primary');
    await page.waitForSelector('#diagnosticPanel td');
    assert.match(await page.innerText('#diagnosticPanel table'),/WAN/);
    await snap('diagnostics-health');
    for (const width of [1121,375]) {
      await page.setViewportSize({width,height:800});
      await checkWidth();
      await snap('diagnostics-health-' + width);
    }
    await page.setViewportSize({width:1366,height:820});
    const downloaded = page.waitForEvent('download');
    await page.locator('#diagnosticPanel .actions button').last().click();
    assert.equal((await downloaded).suggestedFilename(),'firewall404-diagnostics.txt');
    user.lang = 'id';
    await visit('firewall/rules');
    await page.waitForSelector('html[lang=id]');
    await visit('status/live-log');
    await page.waitForSelector('#packetRows button');
    assert.equal(await page.innerText('#packetRows button'), 'Buat rule dari baris ini');
    assert.equal(await page.innerText('#historyPanel summary'), 'Riwayat konfigurasi dan backup');
    Object.assign(replies.state, {pending:true, now:100, deadline:120100, canConfirm:true});
    await page.setViewportSize({width:375,height:690});
    // Wait for the responsive navigation change handler before opening the menu.
    await page.waitForSelector('#primaryNav[hidden]', { state: 'attached' });
    await visit('firewall/rules');
    await page.waitForSelector('#pending #confirm');
    await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
    assert.match(await page.innerText('#countdown'), /1[12]\d s/);
    await page.click('#menuToggle');
    await page.click('[aria-controls=links-firewall]');
    assert.equal(await page.locator('#primaryNav a[href="#/dashboard"]').count(), 0);
    const pendingBounds = await page.locator('#pending').boundingBox();
    assert.ok(pendingBounds.y >= 0 && pendingBounds.y <= 60);
    assert.ok((await page.locator('#primaryNav').boundingBox()).y >= pendingBounds.y + pendingBounds.height - 1);
    await snap('mobile-menu');
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    assert.equal(await page.isVisible('#primaryNav'),false);
    await visit('system/security');
    await page.waitForSelector('#security');
    assert.equal(await page.isVisible('#pending #revert'),true);
    await snap('security-id-pending');
    replies.state.canConfirm = false;
    await page.click('#dashBtn');
    await page.waitForSelector('#dashboard');
    assert.equal(await page.isVisible('#pending'),true);
    assert.equal(await page.isVisible('#confirm'),false);
    assert.equal(await page.isVisible('#revert'),false);
    // Exercise every role-visible destination with a pending rollback, including
    // responsive menu transitions and pages without an editable configuration.
    const destinations = await page.locator('#primaryNav a').evaluateAll(links => links.map(a => a.hash.slice(2)));
    assert.equal(destinations.length, 41);
    assert.equal(new Set(destinations).size, destinations.length);
    for (const path of destinations) {
      await visit(path);
      await page.waitForFunction(() => document.activeElement === document.getElementById('crumbs'));
      if (path === 'interfaces/overview') assert.equal(await page.isVisible('#interfaceCreate'),false);
      if (path === 'system/update') {
        await page.locator('#software button').first().click();
        await page.waitForSelector('#softwareInstall:disabled');
      }
      await page.evaluate(() => new Promise(requestAnimationFrame));
      await checkWidth();
      const bar = await page.locator('#pending').boundingBox();
      assert.ok(bar && bar.y >= 0 && bar.y + bar.height < 300, path);
      assert.equal(await page.isVisible('#confirm'),false);
      assert.equal(await page.locator('.workspace > section:visible').count(),1,path);
      assert.equal(await page.locator('#crumbs [aria-current]').count(),1,path);
    }
    await visit('system/users');
    await page.waitForSelector('#users');
    user.role = 'viewer';
    user.theme = 'dark';
    const flowCount = conntrackReads;
    await page.reload();
    await page.waitForSelector('#identity strong', {state:'attached'});
    await page.waitForURL('**/#/dashboard');
    assert.equal(await page.innerText('#identity small'), 'viewer');
    await page.click('#dashBtn');
    await page.waitForSelector('#dashServices .active');
    await snap('dashboard-dark-mobile');
    assert.equal(await page.innerText('#dashboard h2'), 'Dasbor');
    assert.equal(await page.getAttribute('html', 'data-theme'), 'dark');
    assert.equal(await page.innerText('#cpuValue'), '18,7%');
    assert.equal(await page.isVisible('#dashConnections'), false);
    assert.equal(conntrackReads, flowCount);
    assert.equal(new URL(page.url()).hash, '#/dashboard');
    assert.equal(await page.locator('#links-services, #links-vpn, #primaryNav a[href="#/system/users"]').count(),0);
    assert.equal(await page.locator('#links-diagnostics').count(),0);
    assert.deepEqual(await page.locator('#systemTabs a').evaluateAll(links => links.map(a => a.hash)),
      ['#/system/general','#/system/security','#/system/sessions','#/system/advanced']);
    await visit('system/advanced');
    assert.equal(await page.isVisible('#allowForm'),false);
    assert.equal(await page.isVisible('#backendForm'),false);
    await snap('system-viewer-dark-id');
    await page.evaluate(() => { location.hash = '#/system/backup'; });
    await page.waitForURL('**/#/dashboard');
    assert.equal(await page.isVisible('#historyView'),false);
    await page.evaluate(() => { location.hash = '#/status/connections'; });
    await page.waitForURL('**/#/dashboard');
    assert.equal(conntrackReads, flowCount);
    await visit('firewall/aliases');
    await page.waitForSelector('#aliasEmpty');
    assert.equal(await page.isVisible('#aliasEditor'), false);
    assert.equal(await page.locator('#firewallTabs a[href="#/firewall/linux"]').count(), 0);
    assert.equal(await page.locator('#firewallTabs a').count(),2);
    assert.equal(await page.isVisible('#pending'), true);
    await snap('aliases-viewer-dark');
    await visit('status/health');
    await page.waitForSelector('#dashServices .active');
    assert.equal(await page.locator('#statusTabs a').count(), 1);
    await page.waitForSelector('#dashServices small');
    await snap('health-dark-mobile');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.equal(conntrackReads, flowCount);
    await visit('interfaces/zones');
    await page.waitForSelector('#zonePanel');
    assert.equal(await page.isVisible('#confirm'),false);
    assert.equal(await page.locator('#primaryNav a[href="#/vpn/wireguard"]').count(),0);
    assert.equal(await page.locator('#serviceTabs a').count(),0);
    assert.equal(await page.locator('#interfaceTabs a').count(),4);
    assert.equal(await page.locator('#interfaceTabs a[href="#/interfaces/wan"]').count(),0);
    assert.equal(await page.locator('#interfaceTabs a[href="#/interfaces/multi-wan"]').count(),0);
    await interfaceTab('overview');
    assert.equal(await page.isVisible('#override'),false);
    assert.equal(await page.locator('#netList button').count(),0);
    assert.equal(await page.isVisible('#pending'),true);
    assert.equal(await page.isVisible('#interfaceCreate'),false);
    await snap('overview-viewer-dark');
    assert.deepEqual(errors, []);
    console.log('Login, 2FA prompt, help, appearance, System tabs, 2FA cleanup, reauthentication and network controls, interface views, firewall views, live log and draft rules, dashboard, services, HA review, FRR review, IDS/IPS review, CAKE review, Multi-WAN review, GeoIP review, WireGuard status, draft and export, protection preview and exceptions, history and permissions passed');
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });

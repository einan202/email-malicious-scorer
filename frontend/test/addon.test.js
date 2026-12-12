// Runs Code.gs with fake Google services and a fake backend.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function load({ status = 200, body = {}, properties } = {}) {
  const requests = [];
  const texts = [];
  const builder = () => {
    const proxy = new Proxy({}, {
      get: (_, name) => (...args) => {
        if (typeof args[0] === 'string') texts.push(args[0]);
        return name === 'build' ? { texts } : proxy;
      },
    });
    return proxy;
  };
  const store = properties || { BACKEND_BASE_URL: 'https://a.ngrok-free.dev', BACKEND_API_KEY: 'k' };
  const message = {
    getFrom: () => 'Alice <alice@example.org>',
    getReplyTo: () => '',
    getSubject: () => 'Hi',
    getPlainBody: () => 'Hello',
    getBody: () => '<p>Hello</p>',
    getRawContent: () => 'Subject: Hi\r\n\r\nHello',
    getAttachments: () => [],
  };
  const asked = [];
  const context = {
    ScriptApp: { AuthMode: { FULL: 'FULL' }, requireAllScopes: (mode) => asked.push(mode) },
    CardService: new Proxy({ TextButtonStyle: {}, HorizontalAlignment: {} }, { get: (t, n) => t[n] || (() => builder()) }),
    PropertiesService: {
      getUserProperties: () => ({
        getProperty: (key) => store[key] || null,
        setProperties: (values) => Object.assign(store, values),
      }),
      getScriptProperties: () => ({ getProperty: () => null }),
    },
    GmailApp: { setCurrentMessageAccessToken() {}, getMessageById: () => message },
    UrlFetchApp: {
      fetch: (url, options) => {
        requests.push({ url, options });
        return { getResponseCode: () => status, getContentText: () => JSON.stringify(body) };
      },
    },
    Utilities: {},
    console: { error() {} },
  };
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'Code.gs'), 'utf8'), context);
  return { context, requests, texts, asked };
}

const event = { gmail: { accessToken: 't', messageId: 'm1' } };

test('sends the email to the configured backend and shows the verdict', () => {
  const result = {
    score: 45,
    verdict: 'suspicious',
    partial: false,
    reasons: [{ message: '<b>Replies</b> differ', points: 15 }],
  };
  const { context, requests, texts } = load({ body: result });
  context.onGmailMessage(event);

  assert.equal(requests[0].url, 'https://a.ngrok-free.dev/api/v1/scan');
  assert.equal(requests[0].options.headers['x-api-key'], 'k');
  assert.equal(requests[0].options.followRedirects, false);
  assert.equal(JSON.parse(requests[0].options.payload).message_id, 'm1');
  const shown = texts.join('\n');
  assert.match(shown, /Suspicious/);
  assert.match(shown, /45/);
  assert.match(shown, /&lt;b&gt;Replies/);
});

test('a backend error is never shown as low risk', () => {
  const { context, texts } = load({ status: 500 });
  context.onGmailMessage(event);

  assert.match(texts.join('\n'), /Could not check this email/);
  assert.doesNotMatch(texts.join('\n'), /Low risk/);
});

test('without settings it asks to connect and sends nothing', () => {
  const { context, requests, texts } = load({ properties: {} });
  context.onGmailMessage(event);

  assert.equal(requests.length, 0);
  assert.match(texts.join('\n'), /Backend address/);
});

test('blocking asks first, then calls the backend', () => {
  const { context, requests, texts } = load();
  const action = { commonEventObject: { parameters: { sender: 'bad@evil.net' } } };

  context.onConfirmBlock(action);
  assert.equal(requests.length, 0);
  assert.match(texts.join('\n'), /bad@evil\.net/);

  context.onBlockSender(action);
  assert.equal(requests[0].url, 'https://a.ngrok-free.dev/api/v1/blocklist');
  assert.equal(JSON.parse(requests[0].options.payload).value, 'bad@evil.net');
});

test('a failed connection says why', () => {
  const { context, texts } = load();
  context.UrlFetchApp.fetch = () => {
    throw new Error('You do not have permission to call UrlFetchApp.fetch');
  };
  context.onGmailMessage(event);

  assert.match(texts.join('\n'), /do not have permission/);
});

test('asks for missing permissions before doing anything', () => {
  for (const open of ['onHomepage', 'onGmailMessage']) {
    const { context, requests, asked } = load();
    context.ScriptApp.requireAllScopes = (mode) => {
      asked.push(mode);
      throw new Error('authorization prompt');
    };
    assert.throws(() => context[open](event), /authorization prompt/);
    assert.deepEqual(asked, ['FULL']);
    assert.equal(requests.length, 0);
  }
});

test('an error message does not repeat the request path or the sender', () => {
  const { context, texts } = load();
  context.UrlFetchApp.fetch = (url) => {
    throw new Error(`Address unavailable: ${url}`);
  };
  context.onUnblockSender({ commonEventObject: { parameters: { sender: 'victim@example.org' } } });

  const shown = texts.join('\n');
  assert.match(shown, /Address unavailable: https:\/\/a\.ngrok-free\.dev/);
  assert.doesNotMatch(shown, /victim|blocklist/);
});

test('the result shows a ten-step risk meter and an icon for each reason', () => {
  const body = {
    score: 50,
    verdict: 'suspicious',
    partial: true,
    reasons: [{ message: 'A link differs.', points: 30, category: 'links' }],
  };
  const { context, texts } = load({ body });
  context.onGmailMessage(event);

  assert.equal(context.riskMeter_(50), '■■■■■□□□□□');
  assert.equal(context.riskMeter_(0), '□'.repeat(10));
  assert.equal(context.riskMeter_(100), '■'.repeat(10));
  const shown = texts.join('\n');
  assert.match(shown, /■{5}□{5}/);
  assert.ok(texts.includes('link'));
  assert.ok(texts.includes('+30 points'));
  assert.match(shown, /not checked/);
});

test('each reputation check has its own status row', () => {
  const body = { status: 'ok', checks: { safe_browsing: true, virustotal: false } };
  const { context, texts } = load({ body });
  context.onHomepage();

  // Separate short strings stay readable in right-to-left Gmail.
  for (const label of ['Backend', 'Safe Browsing', 'VirusTotal']) {
    assert.ok(texts.includes(label), label);
  }
  const values = texts.map((text) => (/<b>(.*)<\/b>/.exec(text) || [])[1]).filter(Boolean);
  assert.deepEqual(values, ['Connected', 'On', 'Off']);
});

test('a banner from the backend replaces the text score, and only a PNG is accepted', () => {
  const base = { score: 50, verdict: 'suspicious', reasons: [] };
  const banner = 'data:image/png;base64,AAAA';
  const good = load({ body: { ...base, banner } });
  good.context.onGmailMessage(event);
  assert.ok(good.texts.includes(banner));
  assert.ok(!good.texts.includes('Risk score'));

  const bad = load({ body: { ...base, banner: 'https://evil.example/x.png' } });
  bad.context.onGmailMessage(event);
  assert.ok(!bad.texts.includes('https://evil.example/x.png'));
  assert.ok(bad.texts.includes('Risk score'));
});

test('a partial scan is warned about in words, and no column layout is used', () => {
  const body = { score: 0, verdict: 'low_risk', partial: true, reasons: [] };
  const { context, texts } = load({ body });
  context.onGmailMessage(event);

  assert.ok(texts.includes('warning'), 'warning icon');
  assert.match(texts.join('\n'), /not checked/);
  const source = fs.readFileSync(path.join(__dirname, '..', 'Code.gs'), 'utf8');
  assert.doesNotMatch(source, /newColumns/);
});

test('the home screen shows the graphic, offers history and folds the settings away', () => {
  const body = {
    status: 'ok',
    checks: { safe_browsing: true, virustotal: true },
    recent: { checked: 4, suspicious: 1, malicious: 2 },
    banner: 'data:image/png;base64,HOME',
  };
  const { context, texts } = load({ body });
  context.onHomepage();

  assert.ok(texts.includes(body.banner));
  assert.ok(texts.includes('Recent scans'));
  assert.ok(texts.includes('onShowHistory'));
  assert.match(texts.join('\n'), /4 checked, 1 suspicious, 2 malicious/);
  assert.ok(!texts.includes('VirusTotal'), 'status rows are part of the graphic');
});

test('totals that the backend did not send are not shown as zero', () => {
  const body = { status: 'ok', checks: { safe_browsing: true, virustotal: true }, recent: null };
  const { context, texts } = load({ body });
  context.onHomepage();

  assert.ok(texts.includes('Recent scans'));
  assert.doesNotMatch(texts.join('\n'), /checked, /);
});

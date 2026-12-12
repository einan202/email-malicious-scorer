const test = require('node:test');
const assert = require('node:assert/strict');
const x = require('../extract.js');

test('parses a display name and address', () => {
  assert.deepEqual(x.parseAddress('"PayPal Support" <Help@Evil.COM>'), {
    name: 'PayPal Support',
    email: 'help@evil.com',
    domain: 'evil.com',
  });
  assert.equal(x.parseAddress('bob@example.org').name, '');
});

test('trusts only the first authentication header, and only from Gmail', () => {
  const gmail = 'Authentication-Results: mx.google.com;\r\n dkim=pass; spf=softfail;\r\n dmarc=fail\r\n';
  const forged = 'Authentication-Results: evil.example; spf=pass; dkim=pass; dmarc=pass\r\n';
  assert.deepEqual(x.parseAuthentication(gmail + '\r\nbody'), {
    spf: 'softfail',
    dkim: 'pass',
    dmarc: 'fail',
  });
  const unknown = { spf: 'unknown', dkim: 'unknown', dmarc: 'unknown' };
  assert.deepEqual(x.parseAuthentication(forged + gmail + '\r\n'), unknown);
  assert.deepEqual(x.parseAuthentication('Subject: hi\r\n\r\n' + gmail), unknown);
});

test('extracts links without query strings, fragments or mail links', () => {
  const html =
    '<a href="https://evil.net/login?token=secret#x"><b>www.paypal.com</b></a>' +
    '<a href="mailto:a@b.com">mail</a><a href="javascript:alert(1)">run</a>';
  const { links, partial } = x.extractLinks(html, 'see https://plain.example/p?q=1');
  assert.deepEqual(links, [
    { url: 'https://evil.net/login', text: 'www.paypal.com' },
    { url: 'javascript:alert(1)', text: 'run' },
    { url: 'https://plain.example/p', text: '' },
  ]);
  assert.equal(partial, false);
});

test('limits the number of links and reports it', () => {
  const html = Array.from({ length: 60 }, (_, i) => `<a href="https://e.org/${i}">x</a>`).join('');
  const { links, partial } = x.extractLinks(html, '');
  assert.equal(links.length, 50);
  assert.equal(partial, true);
});

test('builds a bounded request and keeps the file extension', () => {
  const request = x.buildScanRequest({
    messageId: 'm1',
    from: 'Alice <alice@example.org>',
    replyTo: 'x@other.net',
    subject: 'a'.repeat(499) + '\u{1F600}',
    plainBody: 'b'.repeat(9000),
    htmlBody: '',
    rawContent: '',
    attachments: [{ filename: 'n'.repeat(300) + '.exe', mediaType: 'x/y', sha256: null }],
    attachmentsSkipped: false,
  });
  assert.equal(request.reply_to_domain, 'other.net');
  assert.equal(request.subject, 'a'.repeat(499));
  assert.equal(request.body_text.length, 5000);
  assert.equal(request.attachments[0].filename.length, 255);
  assert.ok(request.attachments[0].filename.endsWith('.exe'));
  assert.equal(request.partial, false);
});

test('accepts only https backend addresses', () => {
  assert.equal(x.normalizeBackendUrl(' https://a.ngrok-free.dev/api/v1/scan '), 'https://a.ngrok-free.dev');
  assert.equal(x.normalizeBackendUrl('http://a.ngrok-free.dev'), '');
  assert.equal(x.normalizeBackendUrl('https://user@evil.net'), '');
});

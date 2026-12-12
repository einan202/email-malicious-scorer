// Pure email parsing: no Google services here, so Node can test it.
// Paste into Apps Script as extract.gs.

var LIMITS = { links: 50, url: 1000, linkText: 200, subject: 500, body: 5000, name: 200, filename: 255 };

/** Cut to a length without splitting an emoji in half. */
function truncate_(text, limit) {
  var cut = String(text || '').slice(0, limit);
  return /[\uD800-\uDBFF]$/.test(cut) ? cut.slice(0, -1) : cut;
}

function parseAddress(value) {
  var text = String(value || '').trim();
  var match = /^(.*)<([^<>]*)>\s*$/.exec(text);
  var name = match ? match[1].trim().replace(/^"(.*)"$/, '$1') : '';
  var email = (match ? match[2] : text).trim().toLowerCase();
  var at = email.lastIndexOf('@');
  return { name: name, email: email, domain: at < 0 ? '' : email.slice(at + 1) };
}

/**
 * SPF, DKIM and DMARC as Gmail recorded them. Only the first Authentication-Results header counts,
 * and only if Gmail's server wrote it: any other one could come from the sender.
 */
function parseAuthentication(rawContent) {
  var result = { spf: 'unknown', dkim: 'unknown', dmarc: 'unknown' };
  var headers = String(rawContent || '').split(/\r?\n\r?\n/)[0].replace(/\r?\n[ \t]+/g, ' ');
  var header = /^authentication-results:[ \t]*(.*)$/im.exec(headers);
  if (!header || !/^mx\.google\.com\b/i.test(header[1])) return result;
  ['spf', 'dkim', 'dmarc'].forEach(function (name) {
    var found = new RegExp('\\b' + name + '=(pass|fail|softfail)\\b', 'i').exec(header[1]);
    if (found) result[name] = found[1].toLowerCase();
  });
  return result;
}

function decodeEntities_(text) {
  return text
    .replace(/&#x([0-9a-f]+);/gi, function (_, hex) { return String.fromCharCode(parseInt(hex, 16)); })
    .replace(/&#(\d+);/g, function (_, code) { return String.fromCharCode(Number(code)); })
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');
}

/** Links with their visible text. Query strings and fragments can hold secrets, so they are cut. */
function extractLinks(htmlBody, plainBody) {
  var links = [];
  var seen = {};
  var partial = false;

  function add(href, text) {
    var url = decodeEntities_(href).trim();
    if (!url || /^(mailto|tel|cid):|^#/i.test(url)) return;
    if (/^https?:/i.test(url)) url = url.split(/[?#]/)[0];
    var link = { url: truncate_(url, LIMITS.url), text: truncate_(text, LIMITS.linkText) };
    var key = link.url + '\n' + link.text;
    if (seen[key] || (!text && links.some(function (l) { return l.url === link.url; }))) return;
    seen[key] = true;
    if (links.length >= LIMITS.links) partial = true;
    else links.push(link);
  }

  var anchor = /<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi;
  var match;
  while ((match = anchor.exec(htmlBody || '')) !== null) {
    var text = decodeEntities_(match[4].replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim();
    add(match[1] || match[2] || match[3] || '', text);
  }
  (String(plainBody || '').match(/https?:\/\/[^\s<>"')\]]+/gi) || []).forEach(function (url) {
    add(url, '');
  });
  return { links: links, partial: partial };
}

/** The JSON body for POST /api/v1/scan. */
function buildScanRequest(mail) {
  var sender = parseAddress(mail.from);
  var replyTo = parseAddress(mail.replyTo);
  var links = extractLinks(mail.htmlBody, mail.plainBody);
  return {
    message_id: String(mail.messageId),
    sender: {
      email: truncate_(sender.email, 320) || 'unknown',
      name: truncate_(sender.name, LIMITS.name),
      domain: truncate_(sender.domain, 253) || 'unknown.invalid',
    },
    reply_to_domain: truncate_(replyTo.domain, 253) || null,
    subject: truncate_(mail.subject, LIMITS.subject),
    body_text: truncate_(mail.plainBody, LIMITS.body),
    urls: links.links,
    attachments: mail.attachments.map(function (file) {
      return {
        // Keep the end of a long name: the extension is what matters.
        filename: String(file.filename || '').slice(-LIMITS.filename) || 'unnamed',
        media_type: truncate_(file.mediaType, 127) || null,
        sha256: file.sha256,
      };
    }),
    authentication: parseAuthentication(mail.rawContent),
    partial: links.partial || mail.attachmentsSkipped || !sender.domain,
  };
}

/** "https://host" without a path, or "" if the address is not safe to send the key to. */
function normalizeBackendUrl(value) {
  var url = String(value || '').trim().replace(/\/+$/, '').replace(/\/api\/v1\/scan$/, '');
  return /^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(url) ? url : '';
}

if (typeof module !== 'undefined') {
  module.exports = {
    parseAddress: parseAddress,
    parseAuthentication: parseAuthentication,
    extractLinks: extractLinks,
    buildScanRequest: buildScanRequest,
    normalizeBackendUrl: normalizeBackendUrl,
  };
}

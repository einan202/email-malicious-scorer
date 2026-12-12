// Pure email parsing: no Google services here, so Node can test it.
// Paste into Apps Script as extract.gs.

var RISKY_FILE = /\.(apk|bat|cmd|com|dll|exe|hta|html?|img|iso|jar|jse?|lnk|msi|pif|ps1|scr|svg|vbe|vbs|vhd|wsf|docm|dotm|pptm|xlam|xlsm|7z|cab|gz|rar|tar|zip)[ .]*$/i;
var LIMITS = { links: 50, url: 1000, linkText: 200, subject: 500, body: 5000, name: 200, filename: 255 };

/** Drop control characters and unpaired surrogates, which would make the backend reject the scan. */
function clean_(text) {
  return Array.from(String(text || '')).filter(function (ch) {
    var code = ch.codePointAt(0);
    if (code === 9 || code === 10 || code === 13) return true;
    return code >= 32 && code !== 127 && (code < 0xd800 || code > 0xdfff);
  }).join('');
}

/** Cut to a length without splitting an emoji in half. */
function truncate_(text, limit) {
  return clean_(String(text || '').slice(0, limit));
}

function isRiskyFile(filename) {
  return RISKY_FILE.test(String(filename || ''));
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
  // Quoted addresses and comments hold sender-controlled text, so remove both first.
  var value = header[1].replace(/"(\\.|[^"\\])*"/g, '""');
  var previous;
  do {
    previous = value;
    value = value.replace(/\([^()]*\)/g, ' ');
  } while (value !== previous);
  var seen = {};
  value.split(';').forEach(function (clause) {
    var found = /^\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)/i.exec(clause);
    if (!found) return;
    var name = found[1].toLowerCase();
    var outcome = found[2].toLowerCase();
    if (!seen[name] && /^(pass|fail|softfail)$/.test(outcome)) result[name] = outcome;
    seen[name] = true;
  });
  return result;
}

function decodeEntities_(text) {
  return text
    .replace(/&#x([0-9a-f]+);/gi, function (_, hex) { return String.fromCharCode(parseInt(hex, 16)); })
    .replace(/&#(\d+);/g, function (_, code) { return String.fromCharCode(Number(code)); })
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');
}

/** Spell a link the way a browser would read it, without its query string or fragment. */
function normalizeHref_(href) {
  var url = clean_(decodeEntities_(href)).replace(/[\t\r\n]/g, '').trim();
  if (url.indexOf('//') === 0 || url.indexOf('\\\\') === 0) url = 'https:' + url;
  if (/^https?:/i.test(url)) url = url.replace(/\\/g, '/').split(/[?#]/)[0];
  return url;
}

/** Every anchor's href and visible text. Quoted attribute values may contain ">". */
function anchors_(html) {
  var found = [];
  var tag = /<(?:a|area)(?=[\s\/>])((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
  var attribute = /([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g;
  var match;
  while ((match = tag.exec(html)) !== null) {
    var href = null;
    var part;
    attribute.lastIndex = 0;
    while (href === null && (part = attribute.exec(match[1])) !== null) {
      if (part[1].toLowerCase() === 'href') href = part[2] || part[3] || part[4] || '';
    }
    if (href === null) continue;
    var rest = html.slice(tag.lastIndex, tag.lastIndex + 2000);
    var end = rest.search(/<\/a\s*>|<a[\s>]/i);
    var text = (end < 0 ? rest : rest.slice(0, end)).replace(/<[^>]*>/g, ' ');
    found.push({ href: href, text: clean_(decodeEntities_(text)).replace(/\s+/g, ' ').trim() });
  }
  return found;
}

/** How much a link deserves one of the limited places in the request. Lower is sent first. */
function priority_(link, seenHosts) {
  var host = (/^https?:\/\/([^\/]*)/i.exec(link.url) || [])[1] || '';
  var shown = /[a-z0-9-]+\.[a-z]{2,}/i.exec(link.text);
  var odd = !host || host.indexOf('@') >= 0 || host.indexOf('xn--') >= 0 ||
    /^\d+(\.\d+){3}(:\d+)?$/.test(host) ||
    (shown !== null && host.toLowerCase().indexOf(shown[0].toLowerCase()) < 0);
  var repeated = seenHosts[host];
  seenHosts[host] = true;
  return odd ? 0 : repeated ? 2 : 1;
}

/** Links with their visible text. */
function extractLinks(htmlBody, plainBody) {
  var links = [];
  var seen = {};
  var urls = {};

  function add(href, text) {
    var url = normalizeHref_(href);
    if (!url || /^(mailto|tel|cid):|^#/i.test(url)) return;
    var link = { url: truncate_(url, LIMITS.url), text: truncate_(text, LIMITS.linkText) };
    var key = link.url + '\n' + link.text;
    if (seen[key] || (!text && urls[link.url])) return;
    seen[key] = true;
    urls[link.url] = true;
    links.push(link);
  }

  anchors_(String(htmlBody || '')).forEach(function (anchor) { add(anchor.href, anchor.text); });
  (String(plainBody || '').match(/https?:\/\/[^\s<>"')\]]+/gi) || []).forEach(function (url) {
    add(url, '');
  });
  if (links.length <= LIMITS.links) return { links: links, partial: false };

  var hosts = {};
  var ranked = links.map(function (link, index) {
    return { link: link, rank: priority_(link, hosts), index: index };
  });
  ranked.sort(function (a, b) { return a.rank - b.rank || a.index - b.index; });
  return {
    links: ranked.slice(0, LIMITS.links).map(function (item) { return item.link; }),
    partial: true,
  };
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
        filename: clean_(String(file.filename || '').slice(-LIMITS.filename)) || 'unnamed',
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
    isRiskyFile: isRiskyFile,
    parseAuthentication: parseAuthentication,
    extractLinks: extractLinks,
    buildScanRequest: buildScanRequest,
    normalizeBackendUrl: normalizeBackendUrl,
  };
}

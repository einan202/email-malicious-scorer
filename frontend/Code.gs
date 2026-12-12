// Gmail add-on: read the open message, ask the backend for a verdict, show it.
// First the Gmail and card code, then the parsing helpers, which use no Google services.

var MAX_HASHED_FILES = 5;
var MAX_LISTED_FILES = 20;
var MAX_HASHED_BYTES = 10 * 1024 * 1024;
// Cards cannot be styled with CSS. The design rests on one glance: a score ring drawn by the
// backend, then one row with an icon for each reason. Without the image, the card shows the score
// as text with a ten-step meter.
var COLORS = { safe: '#188038', warn: '#b06000', danger: '#d93025', action: '#1a56db', muted: '#5f6368' };
var VERDICTS = {
  low_risk: { title: 'Low risk', icon: 'verified_user', color: COLORS.safe, advice: 'No strong warning signs. Stay careful.' },
  suspicious: { title: 'Suspicious', icon: 'warning', color: COLORS.warn, advice: 'Check with the sender another way before you click.' },
  malicious: { title: 'Malicious', icon: 'dangerous', color: COLORS.danger, advice: 'Do not click, open or reply. Use Gmail\u2019s "Report phishing".' },
};
var CATEGORY_ICONS = {
  authentication: 'key', sender: 'person', links: 'link', attachments: 'attach_file',
  content: 'chat', reputation: 'public', blocklist: 'block',
};

function onHomepage() {
  requirePermissions_();
  var settings = loadSettings_();
  return buildSettingsCard_(settings.url ? checkBackend_(settings) : NOT_CONNECTED_, settings.url);
}

function onGmailMessage(e) {
  requirePermissions_();
  var gmail = e && e.gmail;
  if (!gmail || !gmail.accessToken || !gmail.messageId) {
    return buildTextCard_('Email Risk Scorer', 'Open an email in Gmail to check it.');
  }
  var settings = loadSettings_();
  if (!settings.url || !settings.key) {
    return buildSettingsCard_({ ok: false, message: 'Connect the backend to check this email.' }, settings.url);
  }
  GmailApp.setCurrentMessageAccessToken(gmail.accessToken);
  var message = GmailApp.getMessageById(gmail.messageId);
  var request = readMessage_(message, gmail.messageId);
  var response = callBackend_(settings, 'post', '/api/v1/scan', request);
  return response.ok
    ? buildResultCard_(response.data, request.sender.email)
    : buildErrorCard_(response.error);
}

/**
 * Google lets users grant only some permissions. If one is missing, this stops the run and shows
 * the permission prompt, instead of failing later with "could not reach the backend".
 */
function requirePermissions_() {
  ScriptApp.requireAllScopes(ScriptApp.AuthMode.FULL);
}

function onConfirmBlock(e) {
  var sender = e.commonEventObject.parameters.sender;
  var section = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph()
      .setText('Every email from <b>' + escapeCardText_(sender) + '</b> will be marked malicious.'))
    .addWidget(CardService.newButtonSet()
      .addButton(filledButton_('Block this address', COLORS.danger, senderAction_('onBlockSender', sender))));
  return pushCard_(CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('Block sender?'))
    .addSection(section)
    .build());
}

function onBlockSender(e) {
  var sender = e.commonEventObject.parameters.sender;
  var response = callBackend_(loadSettings_(), 'post', '/api/v1/blocklist', { value: sender });
  return notify_(response.ok ? 'Blocked. Reopen the email to see the new verdict.' : response.error);
}

function onUnblockSender(e) {
  var sender = e.commonEventObject.parameters.sender;
  var path = '/api/v1/blocklist/' + encodeURIComponent(sender);
  var response = callBackend_(loadSettings_(), 'delete', path);
  if (!response.ok) return notify_(response.error);
  var rest = (response.data && response.data.still_blocked_by) || [];
  return notify_(rest.length
    ? 'Still blocked by the entry ' + rest.join(', ') + '.'
    : 'Unblocked. Reopen the email.');
}

function onShowHistory() {
  var response = callBackend_(loadSettings_(), 'get', '/api/v1/history?limit=10');
  if (!response.ok) return pushCard_(buildErrorCard_(response.error));
  var section = CardService.newCardSection();
  response.data.forEach(function (item, index) {
    var verdict = VERDICTS[item.verdict] || VERDICTS.suspicious;
    if (index) section.addWidget(CardService.newDivider());
    section.addWidget(CardService.newDecoratedText()
      .setStartIcon(icon_(verdict.icon))
      .setTopLabel(String(item.scanned_at).slice(0, 16).replace('T', ' ') + ' UTC')
      .setText(colored_(verdict.color, '<b>' + verdict.title + ', ' + Number(item.score) + '</b>'))
      .setBottomLabel((item.reasons || [])[0] || 'No warning signs.')
      .setWrapText(true));
  });
  if (!response.data.length) {
    section.addWidget(CardService.newTextParagraph().setText('Open an email and it will appear here.'));
  }
  return pushCard_(CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('Recent scans').setSubtitle('The last 10 emails you opened'))
    .addSection(section)
    .build());
}

function onOpenSettings() {
  var settings = loadSettings_();
  var state = settings.url ? checkBackend_(settings) : NOT_CONNECTED_;
  return pushCard_(buildSettingsCard_(state, settings.url));
}

function senderAction_(name, sender) {
  return CardService.newAction().setFunctionName(name).setParameters({ sender: sender });
}

function pushCard_(card) {
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().pushCard(card))
    .build();
}

function notify_(text) {
  return CardService.newActionResponseBuilder()
    .setNotification(CardService.newNotification().setText(text))
    .build();
}

function onSaveSettings(e) {
  var inputs = (e.commonEventObject && e.commonEventObject.formInputs) || {};
  var url = normalizeBackendUrl(inputValue_(inputs, 'backendUrl'));
  var key = inputValue_(inputs, 'backendKey').trim();
  var saved = loadSettings_();
  var state;
  if (!url) {
    state = { ok: false, message: 'Enter an https:// address.' };
  } else if (!key && url !== saved.url) {
    state = { ok: false, message: 'Enter the key for this address.' };
  } else {
    var values = { BACKEND_BASE_URL: url };
    if (key) values.BACKEND_API_KEY = key;
    PropertiesService.getUserProperties().setProperties(values);
    state = checkBackend_(loadSettings_());
  }
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().updateCard(buildSettingsCard_(state, url)))
    .build();
}

function inputValue_(inputs, name) {
  var field = inputs[name];
  return (field && field.stringInputs && field.stringInputs.value[0]) || '';
}

function loadSettings_() {
  var user = PropertiesService.getUserProperties();
  var script = PropertiesService.getScriptProperties();
  function read(name) {
    return user.getProperty(name) || script.getProperty(name) || '';
  }
  return { url: normalizeBackendUrl(read('BACKEND_BASE_URL')), key: read('BACKEND_API_KEY') };
}

function readMessage_(message, messageId) {
  var files = message.getAttachments({ includeInlineImages: false });
  // Risky files first, so padding with harmless ones cannot push them out of the scan.
  var ordered = files.filter(function (file) { return isRiskyFile(file.getName()); })
    .concat(files.filter(function (file) { return !isRiskyFile(file.getName()); }));
  var skipped = ordered.length > MAX_HASHED_FILES;
  var attachments = ordered.slice(0, MAX_LISTED_FILES).map(function (file, index) {
    var hash = null;
    if (index < MAX_HASHED_FILES) {
      if (file.getSize() <= MAX_HASHED_BYTES) hash = sha256Hex_(file.getBytes());
      else skipped = true;
    }
    return { filename: file.getName(), mediaType: file.getContentType(), sha256: hash };
  });
  return buildScanRequest({
    messageId: messageId,
    from: message.getFrom(),
    replyTo: message.getReplyTo(),
    subject: message.getSubject(),
    plainBody: message.getPlainBody(),
    htmlBody: message.getBody(),
    rawContent: message.getRawContent(),
    attachments: attachments,
    attachmentsSkipped: skipped,
  });
}

function sha256Hex_(bytes) {
  return Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, bytes)
    .map(function (b) { return ('0' + (b & 0xff).toString(16)).slice(-2); })
    .join('');
}

/** Returns {ok, data} or {ok: false, error}. The key goes only to the configured host. */
function callBackend_(settings, method, path, body) {
  var options = {
    method: method,
    headers: { 'x-api-key': settings.key, 'ngrok-skip-browser-warning': '1' },
    muteHttpExceptions: true,
    followRedirects: false,
  };
  if (body) {
    options.contentType = 'application/json';
    options.payload = JSON.stringify(body);
  }
  try {
    var response = UrlFetchApp.fetch(settings.url + path, options);
    var code = response.getResponseCode();
    if (code === 401) return { ok: false, error: 'The backend rejected the key.' };
    if (code === 204) return { ok: true, data: null };
    if (code !== 200 && code !== 201) {
      return { ok: false, error: 'The backend answered with status ' + code + '.' };
    }
    return { ok: true, data: JSON.parse(response.getContentText()) };
  } catch (error) {
    // The message says what failed (permission, address list, network). It does not hold the key.
    // The path can name the sender, so only the backend address is kept.
    var detail = String((error && error.message) || error)
      .split(settings.url + path).join(settings.url).slice(0, 300);
    console.error(detail);
    return { ok: false, error: 'The backend could not be reached: ' + detail + '.' };
  }
}

var NOT_CONNECTED_ = { ok: false, message: 'Not connected yet.' };

function checkBackend_(settings) {
  var response = callBackend_(settings, 'get', '/api/v1/status');
  if (!response.ok) return { ok: false, message: response.error };
  return {
    ok: true,
    checks: response.data.checks || {},
    recent: response.data.recent,
    banner: String(response.data.banner || ''),
  };
}

function icon_(name) {
  return CardService.newIconImage().setMaterialIcon(CardService.newMaterialIcon().setName(name));
}

function colored_(color, html) {
  return '<font color="' + color + '">' + html + '</font>';
}

/** Ten squares, one for every 10 points. */
function riskMeter_(score) {
  var filled = Math.max(0, Math.min(10, Math.round(score / 10)));
  return new Array(filled + 1).join('\u25a0') + new Array(11 - filled).join('\u25a1');
}

/** Marks English text, so its punctuation stays in place when Gmail reads right to left. */
function ltr_(text) {
  return '\u200e' + text + '\u200e';
}

function filledButton_(label, color, action) {
  return CardService.newTextButton()
    .setText(label)
    .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
    .setBackgroundColor(color)
    .setOnClickAction(action);
}

function textButton_(label, functionName) {
  return CardService.newTextButton()
    .setText(label)
    .setOnClickAction(CardService.newAction().setFunctionName(functionName));
}

function buildResultCard_(result, sender) {
  var verdict = VERDICTS[result.verdict];
  if (!verdict || typeof result.score !== 'number') {
    return buildErrorCard_('The backend sent an unexpected answer.');
  }
  var score = Number(result.score);
  var summary = CardService.newCardSection();
  var banner = String(result.banner || '');
  var partialNote = 'Some parts of this email were not checked.';
  if (banner.indexOf('data:image/png;base64,') === 0) {
    summary.addWidget(CardService.newImage()
      .setImageUrl(banner)
      .setAltText(verdict.title + ', ' + score + ' of 100. ' + verdict.advice +
        (result.partial ? ' ' + partialNote : '')));
  } else {
    summary
      .addWidget(CardService.newDecoratedText()
        .setStartIcon(icon_(verdict.icon))
        .setTopLabel('Risk score')
        .setText(colored_(verdict.color, '<b>' + score + '</b>') + ' / 100'))
      .addWidget(CardService.newTextParagraph().setText(colored_(verdict.color, riskMeter_(score))))
      .addWidget(CardService.newTextParagraph().setText(ltr_(verdict.advice)));
  }
  if (result.partial) {
    summary.addWidget(CardService.newDecoratedText()
      .setStartIcon(icon_('warning'))
      .setText(colored_(COLORS.warn, ltr_(partialNote)))
      .setWrapText(true));
  }

  var why = CardService.newCardSection().setHeader('Why this score');
  var reasons = result.reasons || [];
  reasons.forEach(function (reason, index) {
    if (index) why.addWidget(CardService.newDivider());
    why.addWidget(CardService.newDecoratedText()
      .setStartIcon(icon_(CATEGORY_ICONS[reason.category] || 'flag'))
      .setText(ltr_(escapeCardText_(reason.message)))
      .setBottomLabel('+' + Number(reason.points) + ' points')
      .setWrapText(true));
  });
  if (!reasons.length) {
    why.addWidget(CardService.newTextParagraph().setText('No warning signs were found.'));
  }

  var blocked = reasons.some(function (r) { return r.code === 'blocked_sender'; });
  var block = filledButton_(
    blocked ? 'Unblock sender' : 'Block sender',
    blocked ? COLORS.action : COLORS.danger,
    senderAction_(blocked ? 'onUnblockSender' : 'onConfirmBlock', sender));
  var actions = CardService.newCardSection().addWidget(CardService.newButtonSet()
    .addButton(block)
    .addButton(textButton_('History', 'onShowHistory'))
    .addButton(textButton_('Settings', 'onOpenSettings')));

  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader()
      .setTitle(verdict.title)
      .setSubtitle(result.partial ? 'Partly checked' : 'Email checked'))
    .addSection(summary)
    .addSection(why)
    .addSection(actions)
    .build();
}

function buildErrorCard_(error) {
  var section = CardService.newCardSection()
    .addWidget(CardService.newDecoratedText()
      .setStartIcon(icon_('cloud_off'))
      .setText(escapeCardText_(error))
      .setBottomLabel('Treat the email with care.')
      .setWrapText(true))
    .addWidget(CardService.newButtonSet().addButton(textButton_('Connection settings', 'onOpenSettings')));
  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('Could not check this email'))
    .addSection(section)
    .build();
}

function connectionForm_(url, collapsed) {
  return CardService.newCardSection()
    .setHeader('Backend connection')
    .setCollapsible(collapsed)
    .addWidget(CardService.newTextInput()
      .setFieldName('backendUrl')
      .setTitle('Backend address')
      .setValue(url || ''))
    .addWidget(CardService.newTextInput()
      .setFieldName('backendKey')
      .setTitle('Backend key')
      .setHint('Leave empty to keep the saved key'))
    .addWidget(CardService.newButtonSet().addButton(filledButton_(
      'Save and test', COLORS.action, CardService.newAction().setFunctionName('onSaveSettings'))));
}

/** The home screen. The graphic holds the status; without it, one short row per fact. */
function buildSettingsCard_(state, url) {
  var top = CardService.newCardSection();
  if (state.ok) {
    var recent = state.recent;
    // Say nothing rather than "0 checked" when the backend could not count.
    var summary = recent ? 'Last 50 emails: ' + recent.checked + ' checked, ' + recent.suspicious +
      ' suspicious, ' + recent.malicious + ' malicious. ' : '';
    if (String(state.banner || '').indexOf('data:image/png;base64,') === 0) {
      top.addWidget(CardService.newImage()
        .setImageUrl(state.banner)
        .setAltText('Connected. ' + summary + 'Safe Browsing ' +
          (state.checks.safe_browsing ? 'on' : 'off') + ', VirusTotal ' +
          (state.checks.virustotal ? 'on' : 'off') + '.'));
    } else {
      top.addWidget(statusRow_('Backend', 'Connected', true));
      top.addWidget(statusRow_('Safe Browsing', state.checks.safe_browsing ? 'On' : 'Off', state.checks.safe_browsing));
      top.addWidget(statusRow_('VirusTotal', state.checks.virustotal ? 'On' : 'Off', state.checks.virustotal));
      if (summary) top.addWidget(CardService.newTextParagraph().setText(ltr_(summary)));
    }
    top.addWidget(CardService.newButtonSet().addButton(filledButton_(
      'Recent scans', COLORS.action, CardService.newAction().setFunctionName('onShowHistory'))));
  } else {
    top.addWidget(CardService.newDecoratedText()
      .setStartIcon(icon_('link_off'))
      .setText(escapeCardText_(state.message))
      .setWrapText(true));
  }
  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle(state.ok ? 'Email Risk Scorer' : 'Set up'))
    .addSection(top)
    .addSection(connectionForm_(url, state.ok))
    .build();
}

function statusRow_(label, value, good) {
  return CardService.newDecoratedText()
    .setStartIcon(icon_(good ? 'check_circle' : 'cancel'))
    .setTopLabel(label)
    .setText(colored_(good ? COLORS.safe : COLORS.muted, '<b>' + value + '</b>'))
    .setWrapText(true);
}

function buildTextCard_(title, text) {
  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle(title))
    .addSection(CardService.newCardSection().addWidget(CardService.newTextParagraph().setText(text)))
    .build();
}

function escapeCardText_(text) {
  return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// --- Email parsing ---------------------------------------------------------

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

/** URLs written out in text can carry tokens too, so cut their query strings and fragments. */
function stripQueries_(text) {
  return String(text || '').replace(/((?:https?:\/\/|www\.)[^\s<>"'?#]*)[?#][^\s<>"')\]]*/gi, '$1');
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
    var link = { url: truncate_(url, LIMITS.url), text: truncate_(stripQueries_(text), LIMITS.linkText) };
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
    subject: truncate_(stripQueries_(mail.subject), LIMITS.subject),
    body_text: truncate_(stripQueries_(mail.plainBody), LIMITS.body),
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

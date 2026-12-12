// Gmail add-on: read the open message, ask the backend for a verdict, show it.
// Parsing lives in extract.gs.

var MAX_HASHED_FILES = 5;
var MAX_LISTED_FILES = 20;
var MAX_HASHED_BYTES = 10 * 1024 * 1024;
var VERDICTS = {
  low_risk: { title: '✅ Low risk', color: '#188038', advice: 'No strong warning signs were found. Stay careful.' },
  suspicious: { title: '⚠️ Suspicious', color: '#b06000', advice: 'Do not click links until you check with the sender another way.' },
  malicious: { title: '🛑 Malicious', color: '#d93025', advice: 'Do not click, open or reply. Report it with Gmail’s "Report phishing".' },
};

function onHomepage() {
  var settings = loadSettings_();
  return buildSettingsCard_(settings.url ? checkBackend_(settings) : 'Not connected yet.', settings.url);
}

function onGmailMessage(e) {
  var gmail = e && e.gmail;
  if (!gmail || !gmail.accessToken || !gmail.messageId) {
    return buildTextCard_('Email Risk Scorer', 'Open an email in Gmail to check it.');
  }
  var settings = loadSettings_();
  if (!settings.url || !settings.key) {
    return buildSettingsCard_('Connect the backend to check this email.', settings.url);
  }
  GmailApp.setCurrentMessageAccessToken(gmail.accessToken);
  var message = GmailApp.getMessageById(gmail.messageId);
  var request = readMessage_(message, gmail.messageId);
  var response = callBackend_(settings, 'post', '/api/v1/scan', request);
  return response.ok
    ? buildResultCard_(response.data, request.sender.email)
    : buildErrorCard_(response.error);
}

function onConfirmBlock(e) {
  var sender = e.commonEventObject.parameters.sender;
  var section = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph()
      .setText('Every email from <b>' + escapeCardText_(sender) + '</b> will be marked malicious.'))
    .addWidget(CardService.newTextButton()
      .setText('Block this address')
      .setOnClickAction(senderAction_('onBlockSender', sender)));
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
  response.data.forEach(function (item) {
    var verdict = VERDICTS[item.verdict] || { title: item.verdict };
    section.addWidget(CardService.newDecoratedText()
      .setTopLabel(String(item.scanned_at).slice(0, 16).replace('T', ' ') + ' UTC')
      .setText(escapeCardText_(verdict.title + ' · ' + item.score + '/100'))
      .setBottomLabel((item.reasons || [])[0] || 'No signals fired.')
      .setWrapText(true));
  });
  if (!response.data.length) {
    section.addWidget(CardService.newTextParagraph().setText('No scans yet.'));
  }
  return pushCard_(CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('Recent scans'))
    .addSection(section)
    .build());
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
  var status;
  if (!url) {
    status = 'Enter an https:// address.';
  } else if (!key && url !== saved.url) {
    status = 'Enter the key for this address.';
  } else {
    var values = { BACKEND_BASE_URL: url };
    if (key) values.BACKEND_API_KEY = key;
    PropertiesService.getUserProperties().setProperties(values);
    status = checkBackend_(loadSettings_());
  }
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().updateCard(buildSettingsCard_(status, url)))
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
    return { ok: false, error: 'The backend could not be reached. Is it running, and is ngrok up?' };
  }
}

function checkBackend_(settings) {
  var response = callBackend_(settings, 'get', '/api/v1/status');
  if (!response.ok) return response.error;
  var checks = response.data.checks || {};
  return '✅ Connected. Safe Browsing: ' + (checks.safe_browsing ? 'on' : 'off') +
    '. VirusTotal: ' + (checks.virustotal ? 'on' : 'off') + '.';
}

function buildResultCard_(result, sender) {
  var verdict = VERDICTS[result.verdict];
  if (!verdict || typeof result.score !== 'number') {
    return buildErrorCard_('The backend sent an unexpected answer.');
  }
  var summary = CardService.newCardSection()
    .addWidget(CardService.newDecoratedText()
      .setTopLabel('Risk score')
      .setText('<font color="' + verdict.color + '"><b>' + result.score + ' / 100</b></font>'))
    .addWidget(CardService.newTextParagraph().setText(verdict.advice));
  if (result.partial) {
    summary.addWidget(CardService.newTextParagraph()
      .setText('<b>Partial analysis:</b> some parts of this email were not checked.'));
  }
  var reasons = (result.reasons || []).map(function (reason) {
    return '• ' + escapeCardText_(reason.message) + ' (+' + Number(reason.points) + ')';
  });
  summary.addWidget(CardService.newTextParagraph()
    .setText(reasons.length ? '<b>Why</b><br>' + reasons.join('<br>') : 'No signals fired.'));

  var blocked = (result.reasons || []).some(function (r) { return r.code === 'blocked_sender'; });
  summary.addWidget(CardService.newButtonSet()
    .addButton(CardService.newTextButton()
      .setText(blocked ? 'Unblock sender' : 'Block sender')
      .setOnClickAction(senderAction_(blocked ? 'onUnblockSender' : 'onConfirmBlock', sender)))
    .addButton(CardService.newTextButton()
      .setText('History')
      .setOnClickAction(CardService.newAction().setFunctionName('onShowHistory'))));

  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader()
      .setTitle(verdict.title + (result.partial ? ' (partly checked)' : '')))
    .addSection(summary)
    .build();
}

function buildErrorCard_(error) {
  return buildTextCard_('❔ Could not check this email', escapeCardText_(error) + ' Treat the email with care.');
}

function buildSettingsCard_(status, url) {
  var section = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText(escapeCardText_(status)))
    .addWidget(CardService.newTextInput()
      .setFieldName('backendUrl')
      .setTitle('Backend URL (https://…ngrok…)')
      .setValue(url || ''))
    .addWidget(CardService.newTextInput()
      .setFieldName('backendKey')
      .setTitle('Backend key (leave empty to keep it)'))
    .addWidget(CardService.newTextButton()
      .setText('Save and test')
      .setOnClickAction(CardService.newAction().setFunctionName('onSaveSettings')));
  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('Email Risk Scorer'))
    .addSection(section)
    .build();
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

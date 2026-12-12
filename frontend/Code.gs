function onGmailMessage(e) {
  const gmail = e && e.gmail;
  if (!gmail || !gmail.accessToken || !gmail.messageId) {
    return buildMessageCard_('Open an email in Gmail to see its details.');
  }

  GmailApp.setCurrentMessageAccessToken(gmail.accessToken);
  const message = GmailApp.getMessageById(gmail.messageId);
  const subject = escapeCardText_(message.getSubject() || '(No subject)');
  const sender = escapeCardText_(message.getFrom() || '(Unknown sender)');

  return buildMessageCard_('<b>Subject</b><br>' + subject + '<br><br><b>From</b><br>' + sender);
}

function buildMessageCard_(text) {
  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('Email Risk Scorer'))
    .addSection(CardService.newCardSection()
      .addWidget(CardService.newTextParagraph().setText(text)))
    .build();
}

function escapeCardText_(text) {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

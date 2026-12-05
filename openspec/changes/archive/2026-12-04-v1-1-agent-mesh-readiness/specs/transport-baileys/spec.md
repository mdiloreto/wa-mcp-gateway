# Transport Baileys Spec Delta

## ADDED Requirements

### Requirement: Inbound alt-JID and format-validated quoted stanzaId extraction
Inbound message mapping MUST capture `remoteJidAlt` (`msg.key.remoteJidAlt`), `participantAltJid` (`msg.key.participantAlt`), and `quotedMessageId` (`contextInfo?.stanzaId`) on `TransportInboundMessageEvent`, validating `stanzaId` against `^[A-Za-z0-9_-]{8,64}$` and alt-JIDs against JID format (dropping invalid or absent values) while preserving untrusted sanitization and raw-JID containment.

#### Scenario: Group message maps valid participantJid and participantAltJid
- **WHEN** Baileys delivers a group `WAMessage` with `key.participant = "1234567890:2@lid"` and `key.participantAlt = "5491112345678:1@s.whatsapp.net"`
- **THEN** the emitted `inboundMessage` event includes both `participantJid` and `participantAltJid` for broker-side LID/PN unification

#### Scenario: Direct message maps remoteJidAlt for LID-addressed DM unification
- **WHEN** Baileys delivers a direct `WAMessage` with `key.remoteJid = "1234567890@lid"` and `key.remoteJidAlt = "5491112345678@s.whatsapp.net"`
- **THEN** the emitted `inboundMessage` event includes `remoteJidAlt: "5491112345678@s.whatsapp.net"` so the broker unifies the DM and self-chat drop across both JIDs

#### Scenario: Valid quoted stanzaId is extracted while malformed stanzaId or alt-JID is dropped
- **WHEN** Baileys delivers a reply with `contextInfo.stanzaId = "3EB0AABBCCDD"`
- **THEN** the emitted `inboundMessage` event sets `quotedMessageId: "3EB0AABBCCDD"` alongside the sanitized untrusted `quotedMessage` text
- **AND** when `contextInfo.stanzaId` or `participantAlt` fails format validation (e.g. contains whitespace, control chars, or exceeds 64 chars), the mapper drops that invalid field instead of forwarding untrusted data

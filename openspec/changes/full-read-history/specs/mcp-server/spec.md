## ADDED Requirements

### Requirement: Historical reads through the existing tool surface

The server MUST forward order and search on wa_messages_list, preserve history markers, and expose optional WhatsApp names only as untrusted data. The tool count MUST remain twelve.

#### Scenario: Search contains punctuation

- **WHEN** an authorized caller searches for a phrase containing an ampersand
- **THEN** the broker receives the complete literal query and imported matches retain their history marker

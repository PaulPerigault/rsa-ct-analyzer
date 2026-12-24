// Shared by the page, which empties the textarea before anything else reads it, and the parser.
export const PRIVATE_KEY_BLOCK = /-----BEGIN[^\r\n-]*PRIVATE KEY-----/;
export const PRIVATE_KEY_MESSAGE =
  'Refused: this is a private key. Never paste a private key into a web page. The field was emptied.';

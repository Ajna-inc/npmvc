/**
 * Transparency-log anchoring for issued credentials.
 *
 * Anchor format (stored per publisher as `~/.npmvc/anchors/<issuer-did>.json`):
 *
 *   {
 *     "issuer":      "did:key:z6Mk...",
 *     "lastAnchor":  "2026-04-15T00:00:00Z",
 *     "network":     "npmvc-devnet",
 *     "txHash":      "0x...",
 *     "merkleRoot":  "<sha256-hex>",
 *     "entries":     [
 *       { "credentialId": "urn:uuid:...", "digest": "<sha256-hex>" },
 *       …
 *     ]
 *   }
 *
 * On verify, the policy engine checks that every VC whose
 * `credentialSubject.id` the consumer cares about has a Merkle proof
 * against a known anchor — giving tamper-evident, append-only history
 * of every signature a publisher has ever produced.
 */

export interface AnchorEntry {
  credentialId: string;
  digest: string;
}

export interface AnchorRecord {
  schema: 'https://npmvc.com/schemas/anchor/v1';
  issuer: string;
  network: 'npmvc-devnet' | 'npmvc-testnet' | 'npmvc-mainnet' | 'local-only';
  lastAnchor: string;
  merkleRoot: string;
  /** Populated only for non-local-only networks; otherwise null. */
  txHash: string | null;
  entries: AnchorEntry[];
}

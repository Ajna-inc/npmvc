/**
 * Transport abstraction for pulling credentials from a sidecar
 * registry. The default is HTTPS; an opt-in DIDComm V2 transport lets
 * air-gapped / private-registry setups push VCs end-to-end encrypted.
 */
export interface CredentialTransport {
  readonly name: 'http' | 'didcomm';
  /**
   * Fetch the signed envelopes associated with a package target
   * ("pkg:npm/<name>@<version>").
   */
  fetchCredentials(target: string): Promise<unknown[]>;
}

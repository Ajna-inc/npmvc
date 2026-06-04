import type { CredentialTransport } from './types.js';

/**
 * DIDComm V2 transport — pulls credentials from a publisher's DIDComm mailbox.
 */
export class DidcommTransport implements CredentialTransport {
  readonly name = 'didcomm' as const;
  constructor(public readonly publisherDid: string) {}
  async fetchCredentials(_target: string): Promise<unknown[]> {
    return [];
  }
}

declare module '@qubi-protocol/sdk' {
  import type { KeyObject } from 'node:crypto';

  interface KeyPair {
    publicKey: KeyObject;
    privateKey: KeyObject;
  }

  interface SignedRecord {
    payload: Buffer;
    signature: Buffer;
  }

  interface SourceItem {
    id: string;
    plaintext: Buffer;
    recipientPublicKeys: KeyObject[];
  }

  interface Inventory {
    signedInventory: SignedRecord;
    opening: unknown;
  }

  interface Trust {
    id: string;
    epoch: number;
    authorityPublicKey: KeyObject;
    inventoryDigest: Buffer;
  }

  interface Envelope {
    signedPolicy: SignedRecord;
    header: Buffer;
    body: Buffer;
  }

  interface Batch {
    signedInventory: SignedRecord;
    items: Array<{ id: string; envelope: Envelope }>;
  }

  interface BatchTarget {
    batch: Batch;
    trust: Trust;
    expectedDigest: Buffer;
  }

  interface Audit {
    itemCount: number;
    items: Array<{ id: string; recipientCount: number; plaintextBytes: number }>;
  }

  export const version: string;
  export function keygen(kind: 'authority' | 'recipient'): KeyPair;
  export function issueInventory(input: {
    id: string;
    epoch: number;
    signingKey: KeyObject;
    items: SourceItem[];
  }): Inventory;
  export function inventoryDigest(inventory: SignedRecord): Buffer;
  export function sealBatch(input: { inventory: Inventory; trust: Trust; items: SourceItem[] }): Batch;
  export function encodeBatch(batch: Batch): Buffer;
  export function decodeBatch(bytes: Buffer): Batch;
  export function batchDigest(batch: Batch): Buffer;
  export function auditBatch(input: BatchTarget & {
    inventory: Inventory;
    recipientPrivateKeys: KeyObject[];
  }): Audit;
  export function openBatchItem(input: BatchTarget & { itemId: string; privateKey: KeyObject }): Buffer;
}

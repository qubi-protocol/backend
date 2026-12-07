import {
  auditBatch, batchDigest, decodeBatch, encodeBatch, inventoryDigest, issueInventory,
  keygen, openBatchItem, sealBatch, version as sdkVersion,
} from '@qubi-protocol/sdk';

export { sdkVersion };
export const demoScenario = 'seal-audit-recover';

function stage(label: string, detail: string) {
  return { label, status: 'pass' as const, mode: 'live' as const, detail };
}

function requireDemo(condition: unknown, detail: string): asserts condition {
  if (!condition) throw new Error(detail);
}

export function runSdkDemo() {
  const started = performance.now();
  const checks = [];
  const authority = keygen('authority');
  const bank = keygen('recipient');
  const auditor = keygen('recipient');
  const id = 'synthetic-settlement-demo';
  const epoch = 1;
  const sources = [
    { id: 'ledger', plaintext: Buffer.from('reference,status\nSYNTH-001,settled\n'), recipients: [bank, auditor] },
    { id: 'summary', plaintext: Buffer.from('Synthetic settlement count: 1\n'), recipients: [bank] },
  ];
  const items = sources.map(({ id: itemId, plaintext, recipients }) => ({
    id: itemId,
    plaintext,
    recipientPublicKeys: recipients.map(({ publicKey }) => publicKey),
  }));
  checks.push(stage('Generate ephemeral keys', 'One ML-DSA-65 authority and two ML-KEM-768 recipients.'));

  const inventory = issueInventory({ id, epoch, signingKey: authority.privateKey, items });
  const trust = { id, epoch, authorityPublicKey: authority.publicKey, inventoryDigest: inventoryDigest(inventory.signedInventory) };
  const wire = encodeBatch(sealBatch({ inventory, trust, items }));
  const batch = decodeBatch(wire);
  const expectedDigest = batchDigest(batch);
  checks.push(stage('Seal signed batch', `Two synthetic files, three recovery slots, ${wire.length} encoded bytes.`));

  const recipientPrivateKeys = [bank.privateKey, auditor.privateKey];
  const audit = auditBatch({ batch, inventory, trust, expectedDigest, recipientPrivateKeys });
  requireDemo(audit.itemCount === sources.length && audit.items.every((record, index) =>
    record.id === sources[index].id && record.plaintextBytes === sources[index].plaintext.length
      && record.recipientCount === sources[index].recipients.length), 'Unexpected local audit result');
  checks.push(stage('Audit locally', 'The SDK used private witnesses to audit the signed inventory and every recovery slot.'));

  let verifiedOpens = 0;
  for (const item of sources) {
    for (const recipient of item.recipients) {
      const recovered = openBatchItem({ batch, trust, expectedDigest, itemId: item.id, privateKey: recipient.privateKey });
      requireDemo(recovered.equals(item.plaintext), 'Recovered bytes differ');
      verifiedOpens++;
    }
  }
  checks.push(stage('Recover approved bytes', `All ${verifiedOpens} recipient opens recovered exact byte-for-byte matches.`));

  const first = batch.items[0];
  requireDemo(first, 'Expected a sealed file');
  const changedBody = Buffer.from(first.envelope.body);
  changedBody[changedBody.length - 1] ^= 1;
  const changed = { ...batch, items: [{ ...first, envelope: { ...first.envelope, body: changedBody } }, ...batch.items.slice(1)] };
  let rejected = false;
  try {
    // Supply the changed batch's own digest to exercise the inner authentication check.
    auditBatch({ batch: changed, inventory, trust, expectedDigest: batchDigest(changed), recipientPrivateKeys });
  } catch (error) {
    rejected = error instanceof Error && error.message === 'Payload authentication failed';
    if (!rejected) throw error;
  }
  requireDemo(rejected, 'Changed authentication tag was accepted');
  checks.push(stage('Reject tampered delivery', 'The SDK rejected the altered ciphertext body even with its updated batch digest.'));

  return {
    status: 'complete',
    scenario: demoScenario,
    checks,
    durationMs: Number((performance.now() - started).toFixed(3)),
    evidence: {
      sdkVersion,
      suite: 'ML-KEM-768 + ML-DSA-65 + HKDF-SHA384 + AES-256-KW + AES-256-GCM',
      deliveryBytes: wire.length,
      itemCount: audit.itemCount,
      verifiedOpens,
      exactRecovery: true,
      tamperedDeliveryRejected: true,
      auditMode: 'local-private-witness',
    },
  };
}

import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { readFileSync } from 'node:fs';
import pins from './pins.json' with { type: 'json' };

const fixturePath = new URL('../evidence/public.json', import.meta.url);
const receiptPaths = {
  generic: new URL('../evidence/generic-receipt.json', import.meta.url),
  grouped: new URL('../evidence/grouped-receipt.json', import.meta.url),
};
const WIDTHS = {
  recipient: 1184, plan: 32, seed_matrix: 160, seed_commitment: 128, file_matrix: 98,
  file_commitment: 97, artifact: 32, prepared: 3488, capsule: 1088, wrap: 40, body: 61,
};
const SCALARS = ['epoch', 'slot', 'limit'];
const RECORD_FIELDS = [...Object.keys(WIDTHS), ...SCALARS].sort().join(',');
const NATIVE_REFERENCE = 'https://github.com/qubi-protocol/backend/blob/main/docs/evidence.md';
export const profile = Object.freeze(pins.profile);

function requireEvidence(condition, detail) {
  if (!condition) throw new Error(detail);
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function u32(value) {
  const bytes = Buffer.allocUnsafe(4);
  bytes.writeUInt32BE(value);
  return bytes;
}

function frame(tag, fields) {
  return Buffer.concat([
    Buffer.from(`qubi/v13/${tag}\0`),
    ...fields.flatMap((value) => [u32(value.length), value]),
  ]);
}

function enrollment(record) {
  return frame('enrollment', [
    record.recipient, record.plan, u32(record.epoch), u32(record.limit),
    record.seed_matrix, record.seed_commitment,
  ]);
}

function approval(record) {
  return frame('approval', [
    enrollment(record), u32(record.slot), record.artifact, record.file_matrix, record.file_commitment,
  ]);
}

function journal(record) {
  return frame('receipt', [approval(record), record.capsule, record.wrap, record.body, record.prepared]);
}

function safeBase64(value, length) {
  requireEvidence(typeof value === 'string' && value.length === Math.ceil(length / 3) * 4, 'Incorrect archive base64 length');
  const bytes = Buffer.from(value, 'base64');
  requireEvidence(bytes.length === length && bytes.toString('base64') === value, 'Noncanonical archive base64');
  return bytes;
}

function encodeMatrixPolynomial(rho, row, column) {
  // The byte sampler and packing mirror the independent V14 preprocessing replay.
  const coefficients = [];
  for (let length = 504; coefficients.length < 256; length += 168) {
    const tape = createHash('shake128', { outputLength: length })
      .update(rho)
      .update(Buffer.from([row, column]))
      .digest();
    coefficients.length = 0;
    for (let i = 0; i + 2 < tape.length && coefficients.length < 256; i += 3) {
      const first = tape[i] + ((tape[i + 1] & 15) << 8);
      const second = (tape[i + 1] >> 4) + (tape[i + 2] << 4);
      if (first < 3329) coefficients.push(first);
      if (second < 3329) coefficients.push(second);
    }
  }
  const encoded = Buffer.allocUnsafe(384);
  for (let i = 0; i < 256; i += 2) {
    const first = coefficients[i];
    const second = coefficients[i + 1];
    const position = (i / 2) * 3;
    encoded[position] = first & 255;
    encoded[position + 1] = (first >> 8) | ((second & 15) << 4);
    encoded[position + 2] = second >> 4;
  }
  return encoded;
}

function preprocess(key) {
  const rho = key.subarray(1152);
  const parts = [createHash('sha3-256').update(key).digest()];
  for (let row = 0; row < 3; row++) {
    for (let column = 0; column < 3; column++) {
      parts.push(encodeMatrixPolynomial(rho, row, column));
    }
  }
  return Buffer.concat(parts);
}

let archive;
function readArchive() {
  if (archive) return archive;
  const bytes = readFileSync(fixturePath);
  requireEvidence(sha256(bytes) === pins.publicFixtureSha256, 'Incorrect public fixture pin');
  const fixture = JSON.parse(bytes);
  requireEvidence(
    fixture.profile.image_id === profile.guestImageId
      && fixture.profile.parameters === profile.verifierParameters,
    'Incorrect fixture proof profile',
  );
  const owner = createPublicKey(fixture.trust.owner);
  const identity = createPublicKey(fixture.trust.recipientIdentity);
  const recipient = createPublicKey(fixture.trust.recipientKem);
  requireEvidence(
    owner.asymmetricKeyType === 'ml-dsa-65' && identity.asymmetricKeyType === 'ml-dsa-65'
      && recipient.asymmetricKeyType === 'ml-kem-768',
    'Runtime cannot load the pinned suites',
  );
  archive = { fixture, owner, identity, recipient };
  return archive;
}

function authenticate(delivery) {
  const { fixture, owner, identity, recipient } = readArchive();
  const { record: fields, ownerSignature } = fixture[delivery];
  requireEvidence(Object.keys(fields).sort().join(',') === RECORD_FIELDS, 'Incorrect public record schema');
  const record = {};
  for (const [name, length] of Object.entries(WIDTHS)) {
    const values = fields[name];
    requireEvidence(Array.isArray(values) && values.length === length
      && values.every((value) => Number.isInteger(value) && value >= 0 && value <= 255), 'Incorrect public record bytes');
    record[name] = Buffer.from(values);
  }
  for (const name of SCALARS) {
    requireEvidence(Number.isSafeInteger(fields[name]) && fields[name] >= 0 && fields[name] <= 0xffffffff, 'Incorrect public scope');
    record[name] = fields[name];
  }
  requireEvidence(record.slot < record.limit, 'Unapproved slot');
  requireEvidence(record.recipient.equals(recipient.export({ format: 'raw-public' }))
    && record.seed_matrix.equals(safeBase64(fixture.trust.seedMatrix, 160))
    && record.file_matrix.equals(safeBase64(fixture.trust.fileMatrix, 98)), 'Incorrect public trust anchors');
  requireEvidence(verifySignature(null, enrollment(record), identity, safeBase64(fixture.recipientSignature, 3309)), 'Invalid archived enrollment signature');
  requireEvidence(verifySignature(null, approval(record), owner, safeBase64(ownerSignature, 3309)), 'Invalid archived approval signature');
  requireEvidence(preprocess(record.recipient).equals(record.prepared), 'Incorrect public key preprocessing');
  return record;
}

function readPinnedReceipt(receipt) {
  const pin = pins.receipts[receipt];
  const envelope = JSON.parse(readFileSync(receiptPaths[receipt]));
  const bytes = safeBase64(envelope.proof, pin.bytes);

  requireEvidence(envelope.image_id === profile.guestImageId && sha256(bytes) === pin.sha256, 'Incorrect archived receipt pin');

  // For these two digest-pinned bincode receipts only, the suffix is a u64 length,
  // the literal public journal, and the 32-byte metadata digest.
  const offset = bytes.length - 32 - pin.journalBytes - 8;
  requireEvidence(bytes.readBigUInt64LE(offset) === BigInt(pin.journalBytes), 'Unexpected archived journal shape');
  const publicJournal = bytes.subarray(offset + 8, bytes.length - 32);
  requireEvidence(sha256(publicJournal) === pin.journalSha256, 'Incorrect archived journal pin');
  return { pin, publicJournal };
}

export function assertEvidenceReady() {
  const expected = journal(authenticate('primary'));
  for (const receipt of Object.keys(receiptPaths)) {
    requireEvidence(expected.equals(readPinnedReceipt(receipt).publicJournal), 'Incorrect archived primary journal');
  }
}

export function verifyPinnedEvidence(delivery, receipt) {
  const expectedJournal = journal(authenticate(delivery));
  const { pin, publicJournal } = readPinnedReceipt(receipt);
  const match = expectedJournal.equals(publicJournal);
  const result = pin.nativeReplayed[delivery];
  requireEvidence(match === result, 'Live journal comparison conflicts with release records');

  return {
    status: match ? 'match' : 'mismatch',
    delivery,
    receipt,
    profile,
    checks: [
      { label: 'Signed recipient enrollment', status: 'pass', mode: 'live' },
      { label: 'Signed owner approval', status: 'pass', mode: 'live' },
      { label: 'Public key preprocessing', status: 'pass', mode: 'live' },
      { label: 'Archived receipt SHA-256 pin', status: 'pass', mode: 'pinned' },
      { label: 'Exact delivery and receipt journal', status: match ? 'pass' : 'fail', mode: 'pinned' },
      { label: 'Native STARK replay outcome', status: 'recorded', mode: 'archived' },
    ],
    evidence: {
      deliveryJournalSha256: sha256(expectedJournal),
      receiptJournalSha256: pin.journalSha256,
      receiptSha256: pin.sha256,
      archivedNativeReplay: result,
      reference: NATIVE_REFERENCE,
    },
  };
}

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildMerkleRoot, buildMerkleProof, verifyMerkleProof } from '../../src/anchor/merkle.js';
import { createHash } from 'node:crypto';

function sha256hex(s: string): string {
  return createHash('sha256').update(s).digest('hex');
}

describe('Merkle Tree', () => {
  it('root is deterministic', () => {
    const leaves = ['aaa', 'bbb', 'ccc'].map(sha256hex);
    const r1 = buildMerkleRoot(leaves);
    const r2 = buildMerkleRoot(leaves);
    assert.equal(r1.root, r2.root);
    assert.equal(r1.leafCount, 3);
  });

  it('different leaves produce different root', () => {
    const a = buildMerkleRoot([sha256hex('a'), sha256hex('b')]);
    const b = buildMerkleRoot([sha256hex('x'), sha256hex('y')]);
    assert.notEqual(a.root, b.root);
  });

  it('proof verifies correctly', () => {
    const leaves = ['a', 'b', 'c', 'd'].map(sha256hex);
    const { root } = buildMerkleRoot(leaves);
    const proof = buildMerkleProof(leaves, 2);
    assert.ok(proof);
    assert.ok(verifyMerkleProof(proof, root));
  });

  it('tampered proof fails', () => {
    const leaves = ['a', 'b', 'c', 'd'].map(sha256hex);
    const { root } = buildMerkleRoot(leaves);
    const proof = buildMerkleProof(leaves, 1)!;
    proof.siblings[0] = sha256hex('tampered');
    assert.equal(verifyMerkleProof(proof, root), false);
  });

  it('single leaf works', () => {
    const leaves = [sha256hex('only')];
    const { root, leafCount } = buildMerkleRoot(leaves);
    assert.equal(leafCount, 1);
    assert.ok(root);
  });

  it('empty leaves handled', () => {
    const { root, leafCount } = buildMerkleRoot([]);
    assert.equal(leafCount, 0);
    assert.ok(root);
  });
});

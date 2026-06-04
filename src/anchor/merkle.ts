import { createHash } from 'node:crypto';

/**
 * Minimal Merkle-tree builder for anchor batching.
 *
 * Uses sha256; leaves are pre-hashed digests (hex strings). Algorithm
 * mirrors what `the Rust did_webvh crate` does on the Rust side so that
 * when we anchor on-chain, a consumer can replay our root computation
 * locally and be byte-identical.
 */

export interface MerkleRoot {
  root: string;
  leafCount: number;
}

export interface MerkleProof {
  leaf: string;
  leafIndex: number;
  siblings: string[]; // hex digests, bottom-up
}

export function buildMerkleRoot(leavesHex: string[]): MerkleRoot {
  if (leavesHex.length === 0) {
    return { root: sha256Hex(Buffer.alloc(0)), leafCount: 0 };
  }
  let layer: Buffer[] = leavesHex.map((h) => Buffer.from(h, 'hex'));
  while (layer.length > 1) {
    const next: Buffer[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      const a = layer[i]!;
      const b = layer[i + 1] ?? a; // duplicate last when odd count
      next.push(hashPair(a, b));
    }
    layer = next;
  }
  return { root: layer[0]!.toString('hex'), leafCount: leavesHex.length };
}

export function buildMerkleProof(leavesHex: string[], leafIndex: number): MerkleProof | null {
  if (leafIndex < 0 || leafIndex >= leavesHex.length) return null;
  const leaf = leavesHex[leafIndex]!;
  let layer: Buffer[] = leavesHex.map((h) => Buffer.from(h, 'hex'));
  let idx = leafIndex;
  const siblings: string[] = [];
  while (layer.length > 1) {
    const siblingIdx = idx % 2 === 0 ? idx + 1 : idx - 1;
    const sibling = layer[siblingIdx] ?? layer[idx];
    siblings.push(sibling!.toString('hex'));
    const next: Buffer[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      const a = layer[i]!;
      const b = layer[i + 1] ?? a;
      next.push(hashPair(a, b));
    }
    layer = next;
    idx = Math.floor(idx / 2);
  }
  return { leaf, leafIndex, siblings };
}

export function verifyMerkleProof(proof: MerkleProof, expectedRoot: string): boolean {
  let acc: Buffer = Buffer.from(proof.leaf, 'hex');
  let idx = proof.leafIndex;
  for (const siblingHex of proof.siblings) {
    const sibling: Buffer = Buffer.from(siblingHex, 'hex');
    acc = idx % 2 === 0 ? hashPair(acc, sibling) : hashPair(sibling, acc);
    idx = Math.floor(idx / 2);
  }
  return acc.toString('hex') === expectedRoot;
}

function hashPair(a: Buffer, b: Buffer): Buffer {
  return createHash('sha256').update(a).update(b).digest();
}

function sha256Hex(b: Buffer): string {
  return createHash('sha256').update(b).digest('hex');
}

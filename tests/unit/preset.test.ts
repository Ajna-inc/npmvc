import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { policyForPreset, DEFAULT_POLICY } from '../../src/policy/defaults.js';
import { PolicySchema } from '../../src/policy/types.js';

describe('install-hook presets', () => {
  it('balanced equals DEFAULT_POLICY', () => {
    assert.deepEqual(policyForPreset('balanced'), DEFAULT_POLICY);
  });

  it('strict blocks unattested and requires revocation + audit', () => {
    const p = policyForPreset('strict');
    assert.equal(p.enforcement, 'block');
    assert.equal(p.unattested, 'block');
    assert.equal(p.revocation.required, true);
    assert.equal(p.requireAuditWithin, '90d');
  });

  it('permissive is warn-only across the board', () => {
    const p = policyForPreset('permissive');
    assert.equal(p.enforcement, 'warn');
    assert.equal(p.unattested, 'warn');
    assert.equal(p.publisherContinuity.onUnauthorizedChange, 'warn');
    assert.equal(p.revocation.required, false);
  });

  it('every preset parses via PolicySchema', () => {
    for (const name of ['strict', 'balanced', 'permissive'] as const) {
      assert.doesNotThrow(() => PolicySchema.parse(policyForPreset(name)));
    }
  });

  it('default policy enforces block (changed in 0.5)', () => {
    assert.equal(DEFAULT_POLICY.enforcement, 'block');
    assert.equal(DEFAULT_POLICY.publisherContinuity.onUnauthorizedChange, 'block');
  });
});

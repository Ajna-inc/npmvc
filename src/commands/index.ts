export { initCommand, type InitOptions } from './init.js';
export { attestCommand, type AttestOptions } from './attest.js';
export { verifyCommand, type VerifyOptions } from './verify.js';
export { policyInitCommand, policyShowCommand } from './policy.js';
export { installHookCommand } from './install-hook.js';
export {
  auditPublishCommand,
  auditImportCommand,
  type AuditPublishOptions,
  type AuditImportOptions,
} from './audit.js';
export {
  walletExportCommand, walletImportCommand, walletRotateCommand,
  walletAddGuardianCommand, walletGuardiansCommand, walletSetThresholdCommand,
  walletRecoverCommand, walletApproveRecoveryCommand, walletApplyRecoveryCommand,
  walletEncryptCommand, walletDecryptCommand,
} from './wallet.js';
export { anchorPublishCommand, type AnchorPublishOptions } from './anchor.js';
export { registerCommand, type RegisterOptions } from './register.js';
export { credentialRevokeCommand, type CredentialRevokeOptions, credentialHandoverCommand, type CredentialHandoverOptions } from './credential.js';

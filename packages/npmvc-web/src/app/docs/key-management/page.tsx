import { DocNav } from '../doc-nav';

export default function KeyManagementDocs() {
  return (
    <div>
      <div className="mono" style={{ fontSize: 11, color: 'var(--fg-3)', marginBottom: 16 }}>
        Docs / Guides / Key management
      </div>
      <div className="prose">
        <h1>Key Management</h1>
        <p>Backup, restore, rotate, and recover your publisher key.</p>

        <h2>Where the key lives</h2>
        <pre><code>~/.npmvc/wallet/key.json   (mode 0600, owner-only)</code></pre>

        <h2>At-rest encryption</h2>
        <p>
          By default <code>npmvc init</code> writes a plaintext key file
          (protected only by POSIX 0600 permissions). For stronger
          at-rest protection, encrypt the in-use key with a passphrase:
        </p>
        <pre><code>{`# Create encrypted key from scratch
npmvc init --encrypt --passphrase "your-strong-passphrase"

# Or upgrade an existing plaintext key
npmvc wallet encrypt --passphrase "your-strong-passphrase"

# Undo
npmvc wallet decrypt --passphrase "your-strong-passphrase"`}</code></pre>
        <p>
          Once encrypted, every <code>npmvc</code> command that signs
          (attest, audit publish, credential revoke, …) requires the
          passphrase, supplied via the <code>NPMVC_KEY_PASSPHRASE</code> env var:
        </p>
        <pre><code>{`NPMVC_KEY_PASSPHRASE=... npmvc attest`}</code></pre>
        <p>
          Uses scrypt (N=32768, r=8, p=1) + AES-256-GCM. Minimum
          passphrase length: 8 characters.
        </p>

        <h2>Encrypted backup</h2>
        <pre><code>{`# Export (AES-256-GCM encrypted)
npmvc wallet export --passphrase "strong-secret" > key.enc

# Import on new machine
npmvc wallet import --passphrase "strong-secret" --input key.enc`}</code></pre>
        <p>Safe to store in 1Password, a vault, or a git repo — cannot be decrypted without the passphrase.</p>

        <h2>Auto-backup during init</h2>
        <pre><code>{`npmvc init --backup-passphrase "strong-secret"
# Saves key.enc alongside key.json automatically`}</code></pre>

        <h2>Environment variables (CI)</h2>
        <p>Priority order:</p>
        <ol>
          <li><code>NPMVC_KEY</code> — raw JSON or base64 (inline, no file)</li>
          <li><code>NPMVC_KEY_FILE</code> — path to key file</li>
          <li>Default: <code>~/.npmvc/wallet/key.json</code></li>
        </ol>
        <p>
          If the stored key was created with <code>--encrypt</code>, set
          <code>NPMVC_KEY_PASSPHRASE</code> too (typically as a CI secret).
        </p>

        <h2>Social recovery</h2>
        <p>Set up guardians who can approve key recovery if you lose your device:</p>
        <pre><code>{`# During init
npmvc init --guardians "did:key:z6MkAlice,did:key:z6MkBob,did:key:z6MkCarol" --threshold 2

# Or add later
npmvc wallet add-guardian --did did:key:z6MkAlice
npmvc wallet guardians   # list all`}</code></pre>

        <h3>Recovery flow</h3>
        <pre><code>{`# 1. After key loss — create request
npmvc wallet recover --old-did did:key:z6MkYOUR... --guardians "did1,did2,did3"

# 2. Each guardian approves
npmvc wallet approve-recovery --request recovery-request.json

# 3. Collect approvals and apply
npmvc wallet apply-recovery --approvals approval1.json,approval2.json`}</code></pre>

        <h2>Key rotation (did:webvh)</h2>
        <pre><code>{`npmvc init --method webvh --registry https://npmvc.com
npmvc wallet rotate   # old key signs rotation, backup becomes active`}</code></pre>

        <h2>Transferring a package</h2>
        <pre><code>{`npmvc credential handover --package my-lib --to did:key:z6MkNewOwner...
# New maintainer imports: npmvc audit import handover.jsonld`}</code></pre>

        <h2>Security practices</h2>
        <ul>
          <li>Never commit <code>key.json</code> to git</li>
          <li>Use <code>wallet export</code> for backups, not raw file copy</li>
          <li>In CI, use <code>NPMVC_KEY</code> as a secret</li>
          <li>Set up guardians before you need them</li>
          <li>For key rotation safety, use <code>did:webvh</code> with pre-rotation</li>
        </ul>
      </div>
      <DocNav current="/docs/key-management" />
    </div>
  );
}

import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';

export async function sha512File(path: string): Promise<string> {
  return hashFile(path, 'sha512');
}

export async function sha256File(path: string): Promise<string> {
  return hashFile(path, 'sha256');
}

function hashFile(path: string, algo: 'sha256' | 'sha512'): Promise<string> {
  return new Promise((resolve, reject) => {
    const hasher = createHash(algo);
    createReadStream(path)
      .on('error', reject)
      .on('data', (chunk) => hasher.update(chunk))
      .on('end', () => resolve(hasher.digest('hex')));
  });
}

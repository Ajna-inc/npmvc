/**
 * Storage abstraction for the npmvc registry.
 *
 * Production (Vercel): @vercel/blob — persistent, globally distributed.
 * Development (local): filesystem under .data/
 */

import { promises as fs } from 'node:fs';
import { existsSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';

export interface StorageBackend {
  put(path: string, data: string): Promise<void>;
  get(path: string): Promise<string | null>;
  append(path: string, line: string): Promise<void>;
  list(prefix: string): Promise<string[]>;
  exists(path: string): Promise<boolean>;
  createExclusive(path: string, data: string): Promise<boolean>;
}

export async function readBodyLimited(request: Request, maxBytes = 1_048_576): Promise<string> {
  const cl = request.headers.get('content-length');
  if (cl && parseInt(cl) > maxBytes) throw new Error('request body too large');
  const text = await request.text();
  if (text.length > maxBytes) throw new Error('request body too large');
  return text;
}

/**
 * Vercel Blob storage — persistent across deployments.
 * Works with both public and private stores.
 */
class VercelBlobStorage implements StorageBackend {
  private blob: typeof import('@vercel/blob') | null = null;

  private async getBlobModule() {
    if (!this.blob) {
      this.blob = await import('@vercel/blob');
    }
    return this.blob;
  }

  async put(path: string, data: string): Promise<void> {
    const blob = await this.getBlobModule();
    await blob.put(`npmvc/${path}`, data, {
      access: 'public',
      addRandomSuffix: false,
      allowOverwrite: true,
      contentType: 'application/json',
    });
  }

  async get(path: string): Promise<string | null> {
    const blob = await this.getBlobModule();
    try {
      const result = await blob.list({ prefix: `npmvc/${path}` });
      const match = result.blobs.find((b) => b.pathname === `npmvc/${path}`);
      if (!match) return null;
      const res = await fetch(match.downloadUrl);
      if (!res.ok) return null;
      return res.text();
    } catch {
      return null;
    }
  }

  async append(path: string, line: string): Promise<void> {
    const existing = await this.get(path);
    const newContent = existing ? existing + line + '\n' : line + '\n';
    await this.put(path, newContent);
  }

  async list(prefix: string): Promise<string[]> {
    const blob = await this.getBlobModule();
    try {
      const result = await blob.list({ prefix: `npmvc/${prefix}` });
      return result.blobs
        .map((b) => b.pathname.replace(/^npmvc\//, ''))
        .filter((p) => p !== prefix && p !== `${prefix}/`);
    } catch {
      return [];
    }
  }

  async exists(path: string): Promise<boolean> {
    const blob = await this.getBlobModule();
    try {
      const result = await blob.list({ prefix: `npmvc/${path}` });
      return result.blobs.some((b) => b.pathname === `npmvc/${path}`);
    } catch {
      return false;
    }
  }

  async createExclusive(path: string, data: string): Promise<boolean> {
    if (await this.exists(path)) return false;
    await this.put(path, data);
    return true;
  }
}

/**
 * Local filesystem storage — used in development.
 */
class LocalFileStorage implements StorageBackend {
  private readonly resolvedRoot: string;
  constructor(private root: string = join(process.cwd(), '.data')) {
    this.resolvedRoot = resolve(root);
  }

  private safePath(p: string): string {
    const full = resolve(this.resolvedRoot, p);
    if (!full.startsWith(this.resolvedRoot)) {
      throw new Error('path traversal blocked');
    }
    return full;
  }

  async put(path: string, data: string): Promise<void> {
    const full = this.safePath(path);
    await fs.mkdir(dirname(full), { recursive: true });
    await fs.writeFile(full, data, 'utf8');
  }

  async get(path: string): Promise<string | null> {
    const full = this.safePath(path);
    if (!existsSync(full)) return null;
    return fs.readFile(full, 'utf8');
  }

  async append(path: string, line: string): Promise<void> {
    const full = this.safePath(path);
    await fs.mkdir(dirname(full), { recursive: true });
    await fs.appendFile(full, line + '\n', 'utf8');
  }

  async list(prefix: string): Promise<string[]> {
    const dir = this.safePath(prefix);
    if (!existsSync(dir)) return [];
    try {
      const entries = await fs.readdir(dir);
      return entries.filter((e) => e !== '.DS_Store').map((e) => `${prefix}/${e}`);
    } catch {
      return [];
    }
  }

  async exists(path: string): Promise<boolean> {
    return existsSync(this.safePath(path));
  }

  async createExclusive(path: string, data: string): Promise<boolean> {
    const full = this.safePath(path);
    await fs.mkdir(dirname(full), { recursive: true });
    try {
      await fs.writeFile(full, data, { flag: 'wx', mode: 0o644 });
      return true;
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw err;
    }
  }
}

let _storage: StorageBackend | null = null;

export function getStorage(): StorageBackend {
  if (!_storage) {
    if (process.env.BLOB_READ_WRITE_TOKEN) {
      _storage = new VercelBlobStorage();
    } else {
      _storage = new LocalFileStorage();
    }
  }
  return _storage;
}

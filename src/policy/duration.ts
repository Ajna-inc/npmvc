/**
 * Tiny duration parser: "7d", "24h", "30m", "45s", "1y".
 * Returns milliseconds. Throws on invalid input.
 */
const UNITS: Record<string, number> = {
  s: 1_000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
  w: 604_800_000,
  y: 31_557_600_000, // 365.25 days
};

export function parseDuration(input: string): number {
  const match = input.trim().match(/^(\d+)\s*([smhdwy])$/i);
  if (!match) throw new Error(`Invalid duration: '${input}' (expected e.g. "7d", "24h")`);
  const [, n, unit] = match;
  const ms = UNITS[unit!.toLowerCase()];
  if (!ms) throw new Error(`Invalid duration unit in '${input}'`);
  return Number(n) * ms;
}

export function ageFrom(isoDate: string, now: Date = new Date()): number {
  const ts = Date.parse(isoDate);
  if (Number.isNaN(ts)) throw new Error(`Invalid ISO date: ${isoDate}`);
  return now.getTime() - ts;
}

export function formatAge(ms: number): string {
  if (ms < 60_000) return `${Math.round(ms / 1000)}s`;
  if (ms < 3_600_000) return `${Math.round(ms / 60_000)}m`;
  if (ms < 86_400_000) return `${Math.round(ms / 3_600_000)}h`;
  return `${Math.round(ms / 86_400_000)}d`;
}

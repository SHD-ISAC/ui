import type { FieldErrors } from 'react-hook-form';

import type { Msg } from '@/utils';

const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;

export function isValidIPv4(value: string): boolean {
  return IPV4_RE.test(value.trim());
}

/** Validates an IPv6 address literal (including compressed :: and bracketed forms). */
export function isValidIPv6(value: string): boolean {
  let addr = value.trim();
  if (addr.startsWith('[') && addr.endsWith(']')) {
    addr = addr.slice(1, -1);
  }
  if (!addr || addr.includes('%')) return false;
  const doubleColonParts = addr.split('::');
  if (doubleColonParts.length > 2) return false;

  const parseGroups = (part: string, allowEmbeddedIPv4: boolean): number | null => {
    if (!part) return 0;
    const segments = part.split(':');
    let count = 0;
    for (let i = 0; i < segments.length; i += 1) {
      const seg = segments[i];
      if (!seg) return null;
      if (allowEmbeddedIPv4 && i === segments.length - 1 && seg.includes('.')) {
        if (!isValidIPv4(seg)) return null;
        count += 2;
      } else if (HEXTET_RE.test(seg)) {
        count += 1;
      } else {
        return null;
      }
    }
    return count;
  };

  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0], false);
    const right = parseGroups(doubleColonParts[1], true);
    return left !== null && right !== null && left + right < 8;
  }
  return parseGroups(addr, true) === 8;
}

/** Validates an IPv6 CIDR prefix matching backend netip.ParsePrefix (/16../128). */
export function isValidIPv6Prefix(value: string): boolean {
  const parts = value.trim().split('/');
  if (parts.length !== 2) return false;
  const [addr, bitsStr] = parts;
  if (!/^\d+$/.test(bitsStr)) return false;
  const bits = Number(bitsStr);
  return bits >= 16 && bits <= 128 && isValidIPv6(addr);
}

export function isValidLoopbackHost(value: string): boolean {
  const trimmed = value.trim();
  return trimmed === '127.0.0.1' || trimmed === '::1';
}

export function splitPrefixesText(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

/** Walks nested react-hook-form FieldErrors and returns the first message string. */
export function extractFirstFormError(errors: FieldErrors): string {
  for (const val of Object.values(errors)) {
    if (!val || typeof val !== 'object') continue;
    if ('message' in val && typeof val.message === 'string' && val.message.trim()) {
      return val.message.trim();
    }
    const nested = extractFirstFormError(val as FieldErrors);
    if (nested) return nested;
  }
  return '';
}

export interface ErrorToastApi {
  error: (content: string) => void;
}

export function reportActionFailure(
  msg: Msg<unknown> | null | undefined,
  fallback: string,
  setActionError: (err: string) => void,
  messageApi: ErrorToastApi,
): void {
  const text = msg?.msg?.trim() || fallback;
  setActionError(text);
  // HttpUtil._handleMsg already fires a global toast when msg.msg is non-empty.
  if (!msg?.msg?.trim()) {
    messageApi.error(text);
  }
}

export function reportThrownError(
  err: unknown,
  fallback: string,
  setActionError: (err: string) => void,
  messageApi: ErrorToastApi,
): void {
  const text = err instanceof Error && err.message.trim() ? err.message.trim() : fallback;
  setActionError(text);
  messageApi.error(text);
}

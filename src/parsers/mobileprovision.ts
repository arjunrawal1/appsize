import type {
  IosEntitlementEntry,
  IosEntitlementValue,
  ProvisioningProfileInfo,
  ProvisioningProfileType,
} from '../types.js';
import { parseXmlPlist, type PlistValue } from './bplist.js';

const PLIST_OPEN_TAG = Buffer.from('<plist', 'ascii');
const PLIST_CLOSE_TAG = Buffer.from('</plist>', 'ascii');

function normalizeEntitlementValue(val: PlistValue): IosEntitlementValue | null {
  if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
    return val;
  }
  if (val instanceof Date) {
    return Number.isNaN(val.getTime()) ? null : val.toISOString();
  }
  if (Buffer.isBuffer(val)) {
    return val.toString('base64');
  }
  if (Array.isArray(val)) {
    const items: string[] = [];
    for (const item of val) {
      if (typeof item === 'string') items.push(item);
      else if (typeof item === 'number' || typeof item === 'boolean') items.push(String(item));
      else if (item instanceof Date && !Number.isNaN(item.getTime())) items.push(item.toISOString());
      else if (Buffer.isBuffer(item)) items.push(item.toString('base64'));
    }
    return items;
  }
  if (val && typeof val === 'object') {
    try {
      return JSON.stringify(val);
    } catch {
      return null;
    }
  }
  return null;
}

export function extractEntitlementEntries(
  dict: Record<string, PlistValue> | null | undefined
): IosEntitlementEntry[] {
  if (!dict || typeof dict !== 'object') return [];
  const entries: IosEntitlementEntry[] = [];
  const keys = Object.keys(dict).sort((a, b) => a.localeCompare(b));
  for (const key of keys) {
    const normalized = normalizeEntitlementValue(dict[key] ?? null);
    if (normalized !== null) {
      entries.push({ key, value: normalized });
    }
  }
  return entries;
}

function asString(val: PlistValue | undefined): string | undefined {
  return typeof val === 'string' && val.length > 0 ? val : undefined;
}

function asStringArray(val: PlistValue | undefined): string[] {
  if (!Array.isArray(val)) return [];
  return val.filter((item): item is string => typeof item === 'string');
}

function asIsoDate(val: PlistValue | undefined): string | undefined {
  if (val instanceof Date && !Number.isNaN(val.getTime())) {
    return val.toISOString();
  }
  if (typeof val === 'string' && val.trim().length > 0) {
    const parsed = new Date(val);
    if (!Number.isNaN(parsed.getTime())) return parsed.toISOString();
  }
  return undefined;
}

function classifyProfileType(
  provisionsAllDevices: boolean,
  provisionedDeviceCount: number,
  entitlementsDict: Record<string, PlistValue> | null,
  hasIdentity: boolean
): ProvisioningProfileType {
  if (provisionsAllDevices) {
    return 'enterprise';
  }
  const getTaskAllow = entitlementsDict?.['get-task-allow'] === true;
  if (provisionedDeviceCount > 0) {
    return getTaskAllow ? 'development' : 'ad-hoc';
  }
  if (getTaskAllow) {
    return 'development';
  }
  if (entitlementsDict?.['beta-reports-active'] === true || hasIdentity) {
    return 'app-store';
  }
  return 'unknown';
}

export function extractMobileProvisionXml(buf: Buffer): string | null {
  const start = buf.indexOf(PLIST_OPEN_TAG);
  if (start === -1) return null;
  const end = buf.indexOf(PLIST_CLOSE_TAG, start);
  if (end === -1) return null;
  return buf.subarray(start, end + PLIST_CLOSE_TAG.length).toString('utf8');
}

export function parseMobileProvision(
  buf: Buffer,
  filePath = 'embedded.mobileprovision'
): ProvisioningProfileInfo | null {
  if (buf.length < 32) return null;

  const xml = extractMobileProvisionXml(buf);
  if (!xml) return null;

  let parsed: PlistValue;
  try {
    parsed = parseXmlPlist(xml);
  } catch {
    return null;
  }

  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    Buffer.isBuffer(parsed) ||
    parsed instanceof Date
  ) {
    return null;
  }

  const dict = parsed as Record<string, PlistValue>;
  const rawEntitlements = dict['Entitlements'];
  const entitlementsDict =
    rawEntitlements &&
    typeof rawEntitlements === 'object' &&
    !Array.isArray(rawEntitlements) &&
    !Buffer.isBuffer(rawEntitlements) &&
    !(rawEntitlements instanceof Date)
      ? (rawEntitlements as Record<string, PlistValue>)
      : null;

  const entitlements = extractEntitlementEntries(entitlementsDict);
  const teamIds = asStringArray(dict['TeamIdentifier']);
  const provisionedDevices = asStringArray(dict['ProvisionedDevices']);
  const provisionsAllDevices = dict['ProvisionsAllDevices'] === true;

  const teamId =
    teamIds[0] ??
    asString(entitlementsDict?.['com.apple.developer.team-identifier']);
  const appId =
    asString(entitlementsDict?.['application-identifier']) ??
    asString(entitlementsDict?.['com.apple.application-identifier']);

  const name = asString(dict['Name']);
  const uuid = asString(dict['UUID']);
  const teamName = asString(dict['TeamName']);
  const appIdName = asString(dict['AppIDName']);
  const creationDate = asIsoDate(dict['CreationDate']);
  const expirationDate = asIsoDate(dict['ExpirationDate']);

  const hasIdentity = Boolean(teamId || appId || uuid || name);
  if (!hasIdentity && entitlements.length === 0) {
    return null;
  }

  const profileType = classifyProfileType(
    provisionsAllDevices,
    provisionedDevices.length,
    entitlementsDict,
    hasIdentity
  );

  return {
    path: filePath,
    ...(name ? { name } : {}),
    ...(uuid ? { uuid } : {}),
    profileType,
    ...(teamId ? { teamId } : {}),
    ...(teamName ? { teamName } : {}),
    ...(appId ? { appId } : {}),
    ...(appIdName ? { appIdName } : {}),
    ...(creationDate ? { creationDate } : {}),
    ...(expirationDate ? { expirationDate } : {}),
    provisionsAllDevices,
    provisionedDeviceCount: provisionedDevices.length,
    entitlements,
  };
}

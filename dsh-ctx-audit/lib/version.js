import { readFileSync } from 'node:fs';

const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

/** Published package identity (must match the browser loader id). */
export const PACKAGE_NAME = manifest.name;
export const VERSION = manifest.version;
/** Default namespace segment: public names are mcp__ctxaudit__<raw>. */
export const DEFAULT_SERVER_NAME = 'ctxaudit';

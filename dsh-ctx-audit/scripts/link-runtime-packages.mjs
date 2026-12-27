#!/usr/bin/env node
// Link the installed DSH runtime's @deepseek-ai packages into this package's node_modules
// so local node --test can import the real peer implementations. Run after npm/pnpm commands;
// npm deletes symlinks, so rerun if node_modules is recreated.
import { mkdir, readdir, readFile, realpath, rm, symlink, lstat } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
const projectRoot = resolve(import.meta.dirname, '..');
const runtimeDir = resolve(projectRoot, process.argv[2] ?? join('node_modules', '@deepseek-ai', 'dsh'));
const linkRoot = join(projectRoot, 'node_modules', '@deepseek-ai');
async function exists(p) { try { await lstat(p); return true; } catch { return false; } }
async function main() {
  const manifest = join(runtimeDir, 'package.json');
  if (!(await exists(manifest))) throw new Error(`no DSH runtime at ${runtimeDir}; pass the path to @deepseek-ai/dsh`);
  await readFile(manifest, 'utf8');
  if (await exists(linkRoot)) {
    const st = await lstat(linkRoot);
    if (st.isSymbolicLink()) { console.log(`${linkRoot} already links the whole @deepseek-ai scope; nothing to do`); return; }
    for (const name of ['cordis','cordis-plugin-loader','dsh-tools','dsh-commands','dsh-system-prompt','dsh-skill','dsh-client-ui-primitives']) {
      const link = join(linkRoot, name);
      const target = join(runtimeDir, 'node_modules', '@deepseek-ai', name);
      if (await exists(link)) continue;
      if (!(await exists(target))) continue;
      await mkdir(dirname(link), { recursive: true });
      await symlink(target, link, process.platform === 'win32' ? 'junction' : 'dir');
      console.log('linked', name);
    }
    return;
  }
  await mkdir(linkRoot, { recursive: true });
  const bundled = join(runtimeDir, 'node_modules', '@deepseek-ai');
  const entries = (await exists(bundled)) ? await readdir(bundled, { withFileTypes: true }) : [];
  for (const entry of entries) {
    if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;
    const target = join(bundled, entry.name);
    const link = join(linkRoot, entry.name);
    if (entry.name === 'dsh') continue;
    if (await exists(link)) continue;
    await symlink(target, link, process.platform === 'win32' ? 'junction' : 'dir');
  }
  console.log(`linked ${entries.length} DSH packages into ${linkRoot}`);
}
await main();

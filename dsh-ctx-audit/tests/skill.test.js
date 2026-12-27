import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { parseSkillDocument, loadBundledSkills, registerCtxSkills, SKILL_MANIFEST, FALLBACK_DESCRIPTION } from '../lib/skill.js';
const root = resolve(import.meta.dirname, '..');
const document = readFileSync(join(root, 'skills', 'ctx-audit-auditor', 'SKILL.md'), 'utf8');
function fakeRegistry() { const registered = []; return { registered, register(skill) { registered.push(skill); return () => { const i = registered.indexOf(skill); if (i >= 0) registered.splice(i, 1); }; } }; }
test('bundled skill frontmatter parses into registry metadata and drops frontmatter from content', () => {
  const parsed = parseSkillDocument(document); assert.equal(parsed.name, 'ctx-audit-auditor'); assert.match(parsed.description, /CTX-Audit/); assert.match(parsed.description, /安全审计|CVE|漏洞/); assert.equal(parsed.whenToUse, undefined);
  assert.match(parsed.content, /^# CTX-Audit 审计 skill/); assert.ok(parsed.content.includes('mcp__ctxaudit__')); assert.ok(!parsed.content.includes('name: ctx-audit-auditor'));
  assert.equal(document.length > 30000, true, 'full auditor manual is bundled, not a stub'); assert.equal(/@local\/ctx-audit-web/.test(document), false);
  assert.ok(parsed.content.includes('@local/dsh-ctx-audit')); assert.ok(!parsed.content.includes('@local/ctx-audit-web')); assert.ok(!parsed.content.includes('独立 `console/` 是可选的应用')); assert.ok(!parsed.content.includes('仍可单独构建运行')); assert.ok(!parsed.content.includes('`ctx-audit-mcp` 行'));
});
test('loadBundledSkills resolves shipped skill relative to the package and tolerates CRLF', () => {
  const docs = loadBundledSkills(); assert.equal(docs.length, 1); assert.equal(docs[0].id, 'ctx-audit-auditor'); assert.equal(docs[0].document.name, 'ctx-audit-auditor');
  const crlf = parseSkillDocument('---\r\nname: x\r\ndescription: y\r\n---\r\n\r\nbody\r\n'); assert.deepEqual(crlf, { name: 'x', description: 'y', content: 'body' });
  assert.deepEqual(parseSkillDocument('no frontmatter'), { name: '', description: '', content: 'no frontmatter' });
  assert.deepEqual(parseSkillDocument('---\nname: "quoted name"\n---\nbody'), { name: 'quoted name', description: '', content: 'body' });
  assert.equal(SKILL_MANIFEST[0].path, 'skills/ctx-audit-auditor/SKILL.md'); assert.equal(typeof FALLBACK_DESCRIPTION, 'string');
});
test('registerCtxSkills registers the auditor skill and disposes idempotently', () => {
  const reg = fakeRegistry(); const logs = []; const r = registerCtxSkills(reg, { log: (m) => logs.push(m) });
  assert.equal(r.names.length, 1); assert.deepEqual(r.names, ['ctx-audit-auditor']); assert.equal(r.errors.length, 0);
  const [skill] = reg.registered; assert.equal(skill.name, 'ctx-audit-auditor'); assert.equal(skill.source, 'bundled'); assert.equal(skill.resourceBase.kind, 'opaque'); assert.match(skill.resourceBase.description, /mcp__ctxaudit__/); assert.ok(skill.content.startsWith('# CTX-Audit 审计 skill')); assert.equal('path' in skill, false);
  r.dispose(); r.dispose(); assert.equal(reg.registered.length, 0); assert.deepEqual(logs, []);
});
test('registerCtxSkills is best-effort with a missing or rejecting registry', () => {
  const logs = []; assert.equal(registerCtxSkills(undefined, { log: (m) => logs.push(m) }).names.length, 0); assert.match(logs.join(' '), /no skill registry/);
  const reg = { calls: 0, register() { this.calls += 1; throw new Error('duplicate skill'); } }; const r = registerCtxSkills(reg, { log: () => {} }); assert.equal(r.names.length, 0); assert.equal(r.errors.length, 1); assert.match(r.errors[0], /duplicate skill/); assert.equal(reg.calls, 1);
  r.dispose();
});
#!/usr/bin/env node
/**
 * Print the audit persona declared by the `ctx-audit` preset.
 *
 * The preset is a declaration row consumed by the DSH web app; a headless
 * composition never selects a preset, so nothing applies that persona there.
 * Rather than restate the text in a second place -- where it would drift --
 * both launchers read it from the preset itself and inject it as the leading
 * instruction of the task.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const PRESET = join(HERE, '..', 'plugins', 'ctx-audit-web', 'presets', 'ctx-audit.patch.yml')

let text = ""
try {
  text = readFileSync(PRESET, 'utf8')
} catch {
  process.exit(0)
}

const lines = text.split(/\r?\n/)
const start = lines.findIndex((l) => /^\s*prefix:\s*\|\s*$/.test(l))
if (start < 0) process.exit(0)

// The block scalar ends at the first line indented less than its content.
const indentOf = (s) => s.length - s.trimStart().length
// The block's own indentation is set by its first content line; measuring it
// across the whole rest of the file would pick up whatever follows instead.
const firstBody = lines.slice(start + 1).find((l) => l.trim())
if (firstBody === undefined) process.exit(0)
const bodyIndent = indentOf(firstBody)
const out = []
for (let i = start + 1; i < lines.length; i += 1) {
  const line = lines[i]
  if (line.trim() && indentOf(line) < bodyIndent) break
  out.push(line.slice(Math.min(bodyIndent, indentOf(line))))
}
process.stdout.write(out.join('\n').trim() + '\n')

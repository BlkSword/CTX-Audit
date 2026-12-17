// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0
//! 重复推理 trip-wire 的回归测试（实现随旧 Agent 运行时迁到 experimental/harness）。
//!
//! 真实事故：一次长任务里模型把「让我去做读取」写了几十遍，烧完 131,072 个
//! 输出 token，最后报的是「达到输出上限」——名字对，病因错。样本取自当时日志。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createLoopGuard } from '../../experimental/harness/server/agent.mjs'

test('trips on the loop that burned the output budget', () => {
  const guard = createLoopGuard()
  const loop = [
    'Let me go.',
    "I'll do the reads.",
    'Let me do it.',
    "OK, I'll do the reads.",
    'Let me go.',
    'I will do 3 parallel calls.',
    'Let me go.',
    "OK, I'll do the reads.",
  ]
  let tripped = null
  for (let i = 0; i < 12 && !tripped; i += 1) {
    for (const line of loop) {
      tripped = guard.push(line + '\n')
      if (tripped) break
    }
  }
  assert.ok(tripped, '重复推理必须被识别')
  assert.equal(tripped.kind, 'degenerate_loop')
  assert.ok(tripped.distinct <= 8, '窗口里的不同内容应当很少: ' + tripped.distinct)
})

test('does not trip on a long but productive run', () => {
  const guard = createLoopGuard()
  let tripped = null
  for (let i = 0; i < 300 && !tripped; i += 1) {
    tripped = guard.push('Reading file ' + i + ' and checking its guard at line ' + (i * 7) + '.\n')
  }
  assert.equal(tripped, null, '正常长跑不能误杀')
})

test('ignores short interjections', () => {
  const guard = createLoopGuard()
  let tripped = null
  for (let i = 0; i < 200 && !tripped; i += 1) {
    tripped = guard.push('ok\n\nyes\n\nhm\n\n')
  }
  assert.equal(tripped, null, '短句不构成循环证据')
})

test('a filler phrase repeated many times still trips', () => {
  const guard = createLoopGuard()
  let tripped = null
  for (let i = 0; i < 60 && !tripped; i += 1) {
    tripped = guard.push('let me\n')
  }
  assert.ok(tripped, '同一句反复出现就是循环，与句子长短无关')
})

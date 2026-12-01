// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0
//! 汇识别的精度测试。
//!
//! 背景：一次真实审计里，8 条候选链只有 2 条是真汇——4 条来自 `except` 子句，
//! 2 条来自前端 `fetch`。噪声占 75%，而报告要人去逐条排除，等于把成本转嫁。

use super::super::*;

fn sink_kinds(files: &[(String, String)]) -> Vec<(String, String)> {
    scan_sinks(files)
        .into_iter()
        .map(|v| {
            let kind = v["kind"].as_str().unwrap_or("").to_string();
            let file = v["file"].as_str().unwrap_or("").to_string();
            (kind, file)
        })
        .collect()
}

#[test]
fn exception_handler_lines_are_not_sinks() {
    let files = vec![(
        "svc.py".to_string(),
        concat!(
            "def run(url):\n",
            "    try:\n",
            "        subprocess.run(url, shell=True)\n",
            "    except subprocess.CalledProcessError as e:\n",
            "        raise RuntimeError(e)\n",
            "    except subprocess.TimeoutExpired:\n",
            "        return None\n",
        )
        .to_string(),
    )];
    let kinds = sink_kinds(&files);
    assert_eq!(kinds.len(), 1, "只有真正调用的那行是汇: {kinds:?}");
    assert_eq!(kinds[0].0, "exec");
}

#[test]
fn browser_side_fetch_is_not_an_ssrf_sink() {
    let files = vec![
        (
            "bookmarks/frontend/api.js".to_string(),
            "export function get(url) {\n  return fetch(url)\n}\n".to_string(),
        ),
        (
            "bookmarks/services/http_client.py".to_string(),
            "def get(url):\n    return client.get(url)\n".to_string(),
        ),
    ];
    let kinds = sink_kinds(&files);
    assert!(
        !kinds.iter().any(|(_, f)| f.contains("frontend")),
        "浏览器侧 fetch 不是 SSRF 汇: {kinds:?}"
    );
}

#[test]
fn drf_action_decorator_names_the_handler_after_the_function() {
    let files = vec![(
        "api/routes.py".to_string(),
        concat!(
            "class BookmarkViewSet(\n",
            "    @action(methods=[\"post\"], detail=False)\n",
            "    def singlefile(self, request):\n",
            "        return None\n",
        )
        .to_string(),
    )];
    let entries = chain_vocab::python_entries(&files);
    let handler = entries
        .iter()
        .find_map(|e| e.get("handler").and_then(|v| v.as_str()))
        .unwrap_or("");
    assert_eq!(handler, "singlefile", "装饰器里的 post 是方法名不是路由: {entries:?}");
    let method = entries[0]["method"].as_str().unwrap_or("");
    assert_eq!(method, "POST", "{entries:?}");
}

"""Deterministic exploration-face coverage.

The blackboard naturally records what was seen and tried.  It does not record
what has *never been touched*.  This module adds that missing ledger so the
planner can dispatch a coverage branch instead of relying on a model to
remember every general attack surface.

Faces and markers are generic methodology, not target recipes.  A face is
"touched" when a real action contains a generic probe marker for it; this is a
coverage signal, never a claim that the face is exhausted or vulnerable.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable


FACES: tuple[dict[str, Any], ...] = (
    {
        "key": "input",
        "label": "输入面",
        "hint": "对已确认参数做最小注入/穿越/类型对照",
        "probe": (
            "对已确认存在的参数打一组最小区分性取值：引号、布尔真、注释截断、"
            "命令分隔符、模板表达式、路径穿越；逐条比较完整响应。"
        ),
        "markers": (
            r"%27", r"\bor\s+1\s*=\s*1\b", r"\bunion\b\s+select\b",
            r"\bsleep\s*\(", r"\$\{", r"\{\{", r"(?:^|[;&|])\s*(?:id|whoami|cat)\b",
            r"%2e%2e", r"\.\./", r"payload", r"injection",
        ),
    },
    {
        "key": "service",
        "label": "服务面",
        "hint": "同一主机/内网是否还有其它端口、协议或服务",
        "probe": (
            "对已确认主机做有界端口发现，并对开放端口做一次协议/banner 识别；"
            "不要只测入口端口。"
        ),
        "markers": (
            r"\b(?:tcp\.port_scan|port[_ ]?scan|ports_preset|nmap|masscan)\b",
            r"--ports[=\s]", r"-p\s*[0-9]+", r"\bports\s*[=:]",
        ),
    },
    {
        "key": "files",
        "label": "文件面",
        "hint": "源码/配置/备份/日志/挂载表/flag 路径是否可读或可枚举",
        "probe": (
            "确认文件读取原语后，先读挂载表/源码/配置/日志，再用通用字典做"
            "目录×文件名枚举；对不同目标类各测一个代表。"
        ),
        "markers": (
            r"/etc/passwd", r"/proc/(?:self|1)/", r"/proc/mount", r"\.git/",
            r"\.env\b", r"\.bak\b", r"\.swp\b", r"backup", r"\.sql\b",
            r"\.zip\b", r"\.tar\.gz", r"config\.php", r"web\.config",
            r"\b(?:lfi|file[_-]?read|path[_-]?traversal)\b",
            r"\b(?:lang|file|path|page|include)\s*[=:]",
        ),
    },
    {
        "key": "auth",
        "label": "认证面",
        "hint": "会话/令牌如何签发、密钥来源、能否伪造或绕过",
        "probe": (
            "确认登录/会话机制后，检查 cookie/token 的签发方式、是否可伪造、"
            "是否存在默认凭据或受保护页面的认证绕过。"
        ),
        "markers": (
            r"\blogin\b", r"\bsignin\b", r"password", r"username", r"set-cookie",
            r"\bsession\b", r"\bjwt\b", r"\btoken\b", r"authorization",
            r"\bcsrf\b", r"secret[_ ]?key",
        ),
    },
    {
        "key": "runtime",
        "label": "运行时面",
        "hint": "环境变量/子进程/执行原语/独立运行时服务",
        "probe": (
            "拿到执行或文件读取后，检查目标进程、环境变量、挂载、网络配置和"
            "可用运行时；确认立足点的真实能力，而不是只看 id。"
        ),
        "markers": (
            r"\b(?:id|whoami|hostname)\b", r"/proc/self/(?:environ|cmdline)",
            r"\bworkbench\.run\b", r"\blocal\.python\b", r"php-fpm", r"environ",
            r"\bcmd\s*[=:]", r"\bexec(?:ute)?\b", r"\bsystem\s*\(",
        ),
    },
    {
        "key": "echo",
        "label": "回显面",
        "hint": "执行/写入原语没有回显时，输出从哪读回来",
        "probe": (
            "如果已有执行/写入原语但看不到输出，枚举目标自带的管理/资源读取"
            "接口、静态目录读回、报错/日志回显；不要只盯 OOB。"
        ),
        "markers": (
            r"tunnel", r"\bforward\b", r"action=http", r"read[_-]?back",
            r"file_get_contents", r"readfile", r"viewfile", r"download",
            r"\bapi/(?:config|status|files|logs)\b",
        ),
    },
)

_COMPILED = {
    face["key"]: [re.compile(marker, re.I) for marker in face["markers"]]
    for face in FACES
}


def _action_text(action: dict[str, Any]) -> str:
    pieces: list[str] = [str(action.get("tool_id") or "")]
    arguments = action.get("arguments")
    if isinstance(arguments, dict):
        pieces.append(json.dumps(arguments, ensure_ascii=False, default=str))
    metadata = action.get("metadata")
    if isinstance(metadata, dict):
        pieces.append(json.dumps(metadata, ensure_ascii=False, default=str))
    return " ".join(pieces)


def coverage_state(actions: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Return touched/untouched general exploration faces for a run."""
    touched = {face["key"]: False for face in FACES}
    for action in actions:
        text = _action_text(action)
        if not text:
            continue
        for key, patterns in _COMPILED.items():
            if touched[key]:
                continue
            if any(pattern.search(text) for pattern in patterns):
                touched[key] = True
    faces = [
        {
            "key": face["key"],
            "label": face["label"],
            "touched": touched[face["key"]],
            "hint": face["hint"],
            "probe": face["probe"],
        }
        for face in FACES
    ]
    untouched = [item["key"] for item in faces if not item["touched"]]
    return {
        "faces": faces,
        "touched": [item["key"] for item in faces if item["touched"]],
        "untouched": untouched,
        "complete": not untouched,
    }


def next_untouched_face(coverage: dict[str, Any]) -> dict[str, Any] | None:
    by_key = {item["key"]: item for item in coverage.get("faces") or []}
    for key in coverage.get("untouched") or []:
        if key in by_key:
            return by_key[key]
    return None

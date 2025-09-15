from __future__ import annotations
import json, os
from typing import Any, Dict

_DEFAULT = {
    "max_handles": 200000,
    "whitelist": [],  # process name list
    "deep_timeout_sec": 0,  # 0 = 不限制
    "deep_log_enabled": False,
}

CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'config.json')


def load_config() -> Dict[str, Any]:
    try:
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
                data = json.load(f)
                if not isinstance(data, dict):
                    return dict(_DEFAULT)
                merged = dict(_DEFAULT)
                for k, v in data.items():
                    if k in _DEFAULT:
                        merged[k] = v
                # sanitize
                if not isinstance(merged.get('whitelist'), list):
                    merged['whitelist'] = []
                merged['whitelist'] = [str(x) for x in merged['whitelist'] if x]
                if not isinstance(merged.get('max_handles'), int):
                    merged['max_handles'] = _DEFAULT['max_handles']
                if not isinstance(merged.get('deep_timeout_sec'), int):
                    merged['deep_timeout_sec'] = 0
                merged['deep_timeout_sec'] = max(0, merged['deep_timeout_sec'])
                merged['deep_log_enabled'] = bool(merged.get('deep_log_enabled'))
                return merged
    except Exception:
        pass
    return dict(_DEFAULT)


def save_config(cfg: Dict[str, Any]) -> None:
    data = dict(_DEFAULT)
    data.update(cfg or {})
    try:
        with open(CONFIG_PATH, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

#Config.py  Persistent user settings for CVEngine (~/.cvengine.json)
# Stores interactive defaults (examples, OSV toggle, sandbox mode, export format, fail-on gate). CLI flags always override these.
import json
import os

DEFAULTS = {
    "theme": "dark",
    "examples": 50,
    "check_deps": True,
    "sandbox": "auto",
    "default_export": "ask",
    "fail_on": None,
}


def config_path():
    custom = os.environ.get("CVENGINE_CONFIG")
    if custom:
        return os.path.abspath(os.path.expanduser(custom))
    return os.path.join(os.path.expanduser("~"), ".cvengine.json")


def load_config():
    cfg = dict(DEFAULTS)
    path = config_path()
    if not os.path.isfile(path):
        return cfg
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            for key in DEFAULTS:
                if key in data:
                    cfg[key] = data[key]
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg):
    clean = {key: cfg.get(key, DEFAULTS[key]) for key in DEFAULTS}
    path = config_path()
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(clean, handle, indent=2)
        handle.write("\n")
    return path


def reset_config():
    cfg = dict(DEFAULTS)
    save_config(cfg)
    return cfg

"""JSON-журнал (один запис на рядок) та аналіз журналу.

У журнал НІКОЛИ не потрапляють паролі, ключі, IV/nonce, salt: такі поля маскуються.
"""
import json
import os
import time
from collections import Counter, defaultdict

import config

_path = config.LOG_PATH
SECRET_FIELDS = {"password", "key", "enc_key", "mac_key", "master", "iv", "nonce", "salt", "kcv", "tag", "secret"}


def set_log_path(path: str):
    global _path
    _path = path


def get_log_path() -> str:
    return _path


def log(level: str, op: str, event: str, **fields):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "level": level, "op": op, "event": event}
    for k, v in fields.items():
        rec[k] = "***" if k.lower() in SECRET_FIELDS else v
    os.makedirs(os.path.dirname(_path) or ".", exist_ok=True)
    with open(_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def read_log(path=None):
    path = path or _path
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    out.append({"level": "ERROR", "op": "log", "event": "corrupt_line"})
    return out


def analyze(path=None) -> dict:
    """Підсумок журналу та ознаки інцидентів."""
    recs = read_log(path)
    by = Counter((r.get("op"), r.get("event")) for r in recs)
    errs = Counter(r.get("error") for r in recs if r.get("event") == "error")
    bad_pw = defaultdict(int)
    integrity_files = Counter()
    for r in recs:
        if r.get("error") == "BadPasswordError":
            bad_pw[r.get("key_id", "?")] += 1
        if r.get("error") == "IntegrityError":
            integrity_files[r.get("file", "?")] += 1
    alerts = []
    for f, n in integrity_files.items():
        alerts.append(("ВИСОКИЙ", f"IntegrityError (tag_valid=false) для файлу {f}: {n} раз(и) - файл змінено або пошкоджено"))
    for k, n in bad_pw.items():
        if n >= 3:
            alerts.append(("СЕРЕДНІЙ", f"{n} невдалих введень пароля для ключа {k} - можливий підбір пароля"))
    if errs.get("KeyPolicyError"):
        alerts.append(("НИЗЬКИЙ", f"KeyPolicyError: {errs['KeyPolicyError']} - спроби використати відкликаний/вичерпаний ключ"))
    return {"total": len(recs), "by_op_event": {f"{o}/{e}": n for (o, e), n in sorted(by.items(), key=lambda x: str(x[0]))},
            "errors": dict(errs), "alerts": alerts}

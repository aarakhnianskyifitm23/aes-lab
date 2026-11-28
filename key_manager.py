"""Керування ключами: PBKDF2-HMAC-SHA256 + HKDF, keystore.json (лише метадані), життєвий цикл.

Правила:
  * пароль -> PBKDF2 (випадковий salt 16 Б, >= 200 000 ітерацій) -> майстер-ключ 32 Б;
  * HKDF розділяє майстер-ключ на ключ шифрування (128/192/256 біт), ключ HMAC (256 біт) та kcv;
  * у keystore.json записуються тільки метадані; ключі існують лише в пам'яті;
  * ключ можна використати для шифрування, поки status=active, не минув строк і uses < max_uses;
  * revoked-ключ не шифрує, але раніше створені файли розшифровувати можна.
"""
import hmac
import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import config
from crypto_aes import AesLabError


class KeyPolicyError(AesLabError):
    """Порушення політики ключа (відкликано, вичерпано, прострочено)."""


class BadPasswordError(AesLabError):
    """Неправильний пароль (не збігся kcv)."""


class KeyNotFound(AesLabError):
    pass


@dataclass
class Key:
    key_id: str
    label: str
    key_bits: int
    enc_key: bytes
    mac_key: bytes


def _utc():
    return datetime.now(timezone.utc)


def _fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def check_password_policy(password: str):
    if len(password) < config.MIN_PASSWORD_LEN:
        raise KeyPolicyError(f"пароль має містити щонайменше {config.MIN_PASSWORD_LEN} символів")
    if not (re.search(r"[A-Za-zА-Яа-яІіЇїЄєҐґ]", password) and re.search(r"\d", password)):
        raise KeyPolicyError("пароль має містити літери й цифри")


def _hkdf(master: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(master)


def derive_material(password: str, salt: bytes, iterations: int, key_bits: int):
    """PBKDF2 -> майстер-ключ -> (enc_key, mac_key, kcv). Строгий контроль довжини."""
    if iterations < config.MIN_ITERATIONS:
        raise KeyPolicyError(f"кількість ітерацій PBKDF2 < {config.MIN_ITERATIONS} заборонена")
    if key_bits not in config.KEY_BITS_ALLOWED:
        raise KeyPolicyError(f"довжина ключа {key_bits} біт недопустима {config.KEY_BITS_ALLOWED}")
    if len(salt) != config.SALT_BYTES:
        raise KeyPolicyError("salt має бути 16 байт")
    master = PBKDF2HMAC(algorithm=hashes.SHA256(), length=config.MASTER_BYTES,
                        salt=salt, iterations=iterations).derive(password.encode("utf-8"))
    enc = _hkdf(master, b"aes-lab/enc/v1", key_bits // 8)
    mac = _hkdf(master, b"aes-lab/mac/v1", config.MAC_KEY_BYTES)
    kcv = _hkdf(master, b"aes-lab/kcv/v1", 8)
    return enc, mac, kcv


class KeyManager:
    def __init__(self, path: str = config.KEYSTORE_PATH):
        self.path = path
        self.db = {"version": 1, "keys": []}
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                self.db = json.load(f)

    # ---- зберігання
    def _reload(self):
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                self.db = json.load(f)

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.db, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    # ---- пошук
    def find(self, ident: str) -> dict:
        for k in self.db["keys"]:
            if ident in (k["key_id"], k["label"]):
                return k
        raise KeyNotFound(f"ключ '{ident}' не знайдено")

    def list_keys(self):
        now = _utc()
        out = []
        for k in self.db["keys"]:
            st = k["status"]
            if st == "active" and (now >= _parse(k["expires_at"]) or k["uses"] >= k["max_uses"]):
                st = "exhausted"
            out.append({**k, "effective_status": st})
        return out

    # ---- створення
    def new_key(self, label: str, password: str, key_bits: int = config.DEFAULT_KEY_BITS,
                iterations: int = config.ITERATIONS, max_uses: int = config.DEFAULT_MAX_USES,
                valid_days: int = config.DEFAULT_VALID_DAYS) -> dict:
        self._reload()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", label):
            raise KeyPolicyError("label: 1-40 символів [A-Za-z0-9_.-]")
        if any(k["label"] == label for k in self.db["keys"]):
            raise KeyPolicyError(f"label '{label}' уже використано: повторне використання заборонено")
        check_password_policy(password)
        if max_uses < 1:
            raise KeyPolicyError("max_uses має бути >= 1")
        salt = os.urandom(config.SALT_BYTES)
        while any(k["salt"] == salt.hex() for k in self.db["keys"]):
            salt = os.urandom(config.SALT_BYTES)
        _, _, kcv = derive_material(password, salt, iterations, key_bits)
        now = _utc()
        meta = {"key_id": "k-" + uuid.uuid4().hex[:8], "label": label, "kdf": config.KDF_NAME,
                "iterations": iterations, "salt": salt.hex(), "kcv": kcv.hex(), "key_bits": key_bits,
                "format_version": config.FORMAT_VERSION, "algorithm": "AES",
                "created_at": _fmt(now), "expires_at": _fmt(now + timedelta(days=valid_days)),
                "uses": 0, "max_uses": max_uses, "status": "active"}
        self.db["keys"].append(meta)
        self.save()
        return meta

    # ---- розблокування (ключі лише в пам'яті)
    def unlock(self, ident: str, password: str) -> Key:
        self._reload()
        m = self.find(ident)
        enc, mac, kcv = derive_material(password, bytes.fromhex(m["salt"]), m["iterations"], m["key_bits"])
        if not hmac.compare_digest(kcv.hex(), m["kcv"]):
            raise BadPasswordError("неправильний пароль")
        return Key(m["key_id"], m["label"], m["key_bits"], enc, mac)

    # ---- політика використання
    def check_can_encrypt(self, key_id: str) -> dict:
        self._reload()
        m = self.find(key_id)
        if m["status"] != "active":
            raise KeyPolicyError(f"ключ {m['key_id']} має статус '{m['status']}': шифрувати ним заборонено")
        if _utc() >= _parse(m["expires_at"]):
            raise KeyPolicyError(f"строк дії ключа {m['key_id']} минув ({m['expires_at']}): потрібна ротація")
        if m["uses"] >= m["max_uses"]:
            raise KeyPolicyError(f"ключ {m['key_id']} вичерпав ліміт {m['max_uses']} використань: потрібна ротація")
        return m

    def register_use(self, key_id: str) -> int:
        """Резервує використання ключа (викликається ПЕРЕД шифруванням)."""
        m = self.check_can_encrypt(key_id)
        m["uses"] += 1
        self.save()
        return m["uses"]

    # ---- відкликання та ротація
    def revoke(self, ident: str, reason: str = "manual") -> dict:
        self._reload()
        m = self.find(ident)
        if m["status"] == "revoked":
            raise KeyPolicyError("ключ уже відкликано")
        m["status"] = "revoked"
        m["revoked_at"] = _fmt(_utc())
        m["revoke_reason"] = reason
        self.save()
        return m

    def rotate(self, ident: str, new_password: str, new_label: Optional[str] = None) -> dict:
        self._reload()
        old = self.find(ident)
        if new_label is None:
            base = re.sub(r"-r\d+$", "", old["label"])
            n = 2
            while any(k["label"] == f"{base}-r{n}" for k in self.db["keys"]):
                n += 1
            new_label = f"{base}-r{n}"
        new = self.new_key(new_label, new_password, old["key_bits"], old["iterations"], old["max_uses"])
        if old["status"] != "revoked":
            self.revoke(old["key_id"], reason=f"rotated -> {new['key_id']}")
        self._reload()
        self.find(old["key_id"])["replaced_by"] = new["key_id"]
        self.save()
        return new

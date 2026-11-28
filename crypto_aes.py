"""AES: режими GCM, CBC+HMAC (encrypt-then-MAC) та CTR+HMAC (освітній).

Формат контейнера:
    MAGIC(4) | HDRLEN(2, big-endian) | HEADER(JSON) | CIPHERTEXT | TAG(GCM, 16 Б) або HMAC(32 Б)

Заголовок входить до AAD (GCM) або до даних HMAC (CBC/CTR), тому змінити його
непомітно неможливо. Файли обробляються потоково; результат розшифрування
з'являється під справжнім ім'ям лише після успішної перевірки автентичності.
"""
import hashlib
import hmac as _hmac
import json
import os
import struct
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, padding as sympad
from cryptography.hazmat.primitives import hmac as hmac_lib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import config


# --------------------------------------------------------------------- помилки
class AesLabError(Exception):
    """Базова помилка проєкту."""


class FormatError(AesLabError):
    """Некоректний формат контейнера / пошкоджені структури."""


class IntegrityError(AesLabError):
    """Тег GCM або HMAC не збігся: дані змінено або ключ неправильний."""


class ParamError(AesLabError):
    """Недопустимі параметри шифрування."""


# ------------------------------------------------------------------- параметри
@dataclass
class EncryptionParams:
    """Окремий інтерфейс параметрів шифрування."""
    mode: str = "gcm"
    key_bits: int = config.DEFAULT_KEY_BITS
    padding: str = "pkcs7"          # pkcs7 | ansix923 (лише CBC)
    iv_len: Optional[int] = None    # None -> значення за замовчуванням для режиму
    chunk_size: int = config.CHUNK_SIZE
    block_bits: int = config.BLOCK_BITS

    def effective_iv_len(self) -> int:
        if self.iv_len is not None:
            return self.iv_len
        return config.IV_GCM_DEFAULT if self.mode == "gcm" else config.IV_BLOCK

    def validate(self) -> "EncryptionParams":
        if self.mode not in MODES:
            raise ParamError(f"невідомий режим '{self.mode}'; доступні: {', '.join(MODES)}")
        if self.key_bits not in config.KEY_BITS_ALLOWED:
            raise ParamError(f"довжина ключа {self.key_bits} біт недопустима {config.KEY_BITS_ALLOWED}")
        if self.block_bits != 128:
            raise ParamError("AES має фіксований блок 128 біт")
        if self.padding not in ("pkcs7", "ansix923"):
            raise ParamError("padding: pkcs7 або ansix923")
        iv = self.effective_iv_len()
        if self.mode == "gcm" and iv not in (12, 16):
            raise ParamError("для GCM довжина IV/nonce: 12 (рекомендовано) або 16 байт")
        if self.mode != "gcm" and iv != 16:
            raise ParamError("для CBC/CTR довжина IV: 16 байт")
        if not (4096 <= self.chunk_size <= 64 * 1024 * 1024) or self.chunk_size % 16:
            raise ParamError("chunk_size: від 4096 Б до 64 МіБ, кратний 16")
        return self

    def describe(self) -> dict:
        d = asdict(self)
        d["iv_len"] = self.effective_iv_len()
        return d


# --------------------------------------------------------------------- реєстр
MODES = {}


def register(cls):
    MODES[cls.name] = cls
    return cls


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pack_header(h: dict) -> bytes:
    blob = json.dumps(h, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(blob) > config.MAX_HEADER:
        raise FormatError("заголовок завеликий")
    return config.MAGIC + struct.pack(">H", len(blob)) + blob


def read_header(path: str):
    """Повертає (header_dict, raw_header_bytes). Піднімає FormatError."""
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
            if magic != config.MAGIC:
                raise FormatError("невідомий формат файлу (MAGIC)")
            raw_len = f.read(2)
            if len(raw_len) != 2:
                raise FormatError("файл обірвано в заголовку")
            (hl,) = struct.unpack(">H", raw_len)
            if hl == 0 or hl > config.MAX_HEADER:
                raise FormatError("некоректна довжина заголовка")
            blob = f.read(hl)
            if len(blob) != hl:
                raise FormatError("файл обірвано в заголовку")
    except OSError as e:
        raise FormatError(f"не вдалося прочитати файл: {e}")
    try:
        hdr = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise FormatError("заголовок не є коректним JSON")
    if not isinstance(hdr, dict):
        raise FormatError("заголовок не є об'єктом")
    return hdr, magic + raw_len + blob


class _Base:
    name = ""
    tag_len = 0
    block_aligned = False

    @staticmethod
    def check_key(enc_key, mac_key, params):
        if len(enc_key) * 8 != params.key_bits:
            raise ParamError(f"довжина ключа ({len(enc_key)*8} біт) не збігається з параметрами ({params.key_bits} біт)")
        if len(mac_key) != config.MAC_KEY_BYTES:
            raise ParamError("ключ MAC має бути 256 біт")


# ------------------------------------------------------------------------ GCM
@register
class GCM(_Base):
    name = "gcm"
    tag_len = 16

    @staticmethod
    def encrypt(fi, fo, hdr_raw, hdr, enc_key, mac_key, params):
        iv = bytes.fromhex(hdr["iv"])
        enc = Cipher(algorithms.AES(enc_key), modes.GCM(iv)).encryptor()
        enc.authenticate_additional_data(hdr_raw)
        while True:
            chunk = fi.read(params.chunk_size)
            if not chunk:
                break
            fo.write(enc.update(chunk))
        fo.write(enc.finalize())
        fo.write(enc.tag)

    @staticmethod
    def decrypt(fi, fo, hdr_raw, hdr, ct_start, ct_len, tag, enc_key, mac_key, chunk):
        iv = bytes.fromhex(hdr["iv"])
        dec = Cipher(algorithms.AES(enc_key), modes.GCM(iv, tag)).decryptor()
        dec.authenticate_additional_data(hdr_raw)
        fi.seek(ct_start)
        left = ct_len
        try:
            while left:
                data = fi.read(min(chunk, left))
                left -= len(data)
                fo.write(dec.update(data))
            fo.write(dec.finalize())      # тут перевіряється тег
        except InvalidTag:
            raise IntegrityError("тег GCM не збігся: дані або заголовок змінено (або неправильний ключ)")


# ----------------------------------------------------------------- MAC-режими
class _MacMode(_Base):
    tag_len = 32

    @staticmethod
    def _mac(mac_key, hdr_raw, fi, ct_start, ct_len, chunk):
        h = hmac_lib.HMAC(mac_key, hashes.SHA256())
        h.update(hdr_raw)
        fi.seek(ct_start)
        left = ct_len
        while left:
            data = fi.read(min(chunk, left))
            left -= len(data)
            h.update(data)
        return h

    @classmethod
    def verify(cls, mac_key, hdr_raw, fi, ct_start, ct_len, tag, chunk):
        h = cls._mac(mac_key, hdr_raw, fi, ct_start, ct_len, chunk)
        try:
            h.verify(tag)               # порівняння за сталий час
        except Exception:
            raise IntegrityError("HMAC-SHA256 не збігся: дані або заголовок змінено (або неправильний ключ)")


@register
class CBC(_MacMode):
    name = "cbc"
    block_aligned = True

    @staticmethod
    def _padder(params_padding):
        return (sympad.PKCS7(128) if params_padding == "pkcs7" else sympad.ANSIX923(128))

    @classmethod
    def encrypt(cls, fi, fo, hdr_raw, hdr, enc_key, mac_key, params):
        iv = bytes.fromhex(hdr["iv"])
        enc = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
        pad = cls._padder(params.padding).padder()
        mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
        mac.update(hdr_raw)
        while True:
            chunk = fi.read(params.chunk_size)
            if not chunk:
                break
            ct = enc.update(pad.update(chunk))
            fo.write(ct); mac.update(ct)
        ct = enc.update(pad.finalize()) + enc.finalize()
        fo.write(ct); mac.update(ct)
        fo.write(mac.finalize())

    @classmethod
    def decrypt(cls, fi, fo, hdr_raw, hdr, ct_start, ct_len, tag, enc_key, mac_key, chunk):
        if ct_len < 16 or ct_len % 16:
            raise FormatError("довжина шифртексту CBC має бути кратною 16 байт")
        cls.verify(mac_key, hdr_raw, fi, ct_start, ct_len, tag, chunk)   # спершу MAC!
        iv = bytes.fromhex(hdr["iv"])
        dec = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
        unpad = cls._padder(hdr.get("padding", "pkcs7")).unpadder()
        fi.seek(ct_start)
        left = ct_len
        try:
            while left:
                data = fi.read(min(chunk, left))
                left -= len(data)
                fo.write(unpad.update(dec.update(data)))
            fo.write(unpad.update(dec.finalize()) + unpad.finalize())
        except ValueError:
            raise FormatError("некоректний паддинг")


@register
class CTR(_MacMode):
    name = "ctr"

    @classmethod
    def encrypt(cls, fi, fo, hdr_raw, hdr, enc_key, mac_key, params):
        iv = bytes.fromhex(hdr["iv"])
        enc = Cipher(algorithms.AES(enc_key), modes.CTR(iv)).encryptor()
        mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
        mac.update(hdr_raw)
        while True:
            chunk = fi.read(params.chunk_size)
            if not chunk:
                break
            ct = enc.update(chunk)
            fo.write(ct); mac.update(ct)
        ct = enc.finalize()
        if ct:
            fo.write(ct); mac.update(ct)
        fo.write(mac.finalize())

    @classmethod
    def decrypt(cls, fi, fo, hdr_raw, hdr, ct_start, ct_len, tag, enc_key, mac_key, chunk):
        cls.verify(mac_key, hdr_raw, fi, ct_start, ct_len, tag, chunk)
        iv = bytes.fromhex(hdr["iv"])
        dec = Cipher(algorithms.AES(enc_key), modes.CTR(iv)).decryptor()
        fi.seek(ct_start)
        left = ct_len
        while left:
            data = fi.read(min(chunk, left))
            left -= len(data)
            fo.write(dec.update(data))
        fo.write(dec.finalize())


# ----------------------------------------------------------------- публічний API
def encrypt_file(src: str, dst: str, enc_key: bytes, mac_key: bytes,
                 params: EncryptionParams, key_id: str = "") -> dict:
    """Шифрує src у dst. IV/nonce завжди випадковий (os.urandom); задати вручну не можна."""
    params.validate()
    cls = MODES[params.mode]
    cls.check_key(enc_key, mac_key, params)
    iv = os.urandom(params.effective_iv_len())
    hdr = {"v": config.FORMAT_VERSION, "mode": params.mode, "key_bits": params.key_bits,
           "key_id": key_id, "iv": iv.hex(), "padding": params.padding if params.mode == "cbc" else "none",
           "orig_size": os.path.getsize(src), "created": _now()}
    hdr_raw = _pack_header(hdr)
    tmp = dst + ".part"
    t0, c0 = time.perf_counter(), time.process_time()
    try:
        with open(src, "rb") as fi, open(tmp, "wb") as fo:
            fo.write(hdr_raw)
            cls.encrypt(fi, fo, hdr_raw, hdr, enc_key, mac_key, params)
        os.replace(tmp, dst)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return {"mode": params.mode, "in_size": hdr["orig_size"], "out_size": os.path.getsize(dst),
            "seconds": time.perf_counter() - t0, "cpu_seconds": time.process_time() - c0,
            "overhead": os.path.getsize(dst) - hdr["orig_size"]}


def decrypt_file(src: str, dst: str, enc_key: bytes, mac_key: bytes,
                 chunk_size: int = config.CHUNK_SIZE) -> dict:
    """Розшифровує src у dst. Режим і параметри беруться із заголовка.
    Результат записується у тимчасовий файл і перейменовується лише після успіху."""
    hdr, hdr_raw = read_header(src)
    mode = hdr.get("mode")
    if mode not in MODES:
        raise FormatError(f"невідомий режим у заголовку: {mode!r}")
    cls = MODES[mode]
    iv_hex = hdr.get("iv")
    try:
        iv = bytes.fromhex(iv_hex)
    except (TypeError, ValueError):
        raise FormatError("некоректний IV у заголовку")
    if (mode == "gcm" and len(iv) not in (12, 16)) or (mode != "gcm" and len(iv) != 16):
        raise FormatError("некоректна довжина IV")
    if hdr.get("key_bits") != len(enc_key) * 8:
        raise ParamError(f"ключ {len(enc_key)*8} біт не відповідає файлу ({hdr.get('key_bits')} біт)")
    if hdr.get("v") != config.FORMAT_VERSION:
        raise FormatError("непідтримувана версія формату")
    size = os.path.getsize(src)
    ct_start = len(hdr_raw)
    ct_len = size - ct_start - cls.tag_len
    if ct_len < 0:
        raise FormatError("файл закороткий (немає тегу)")
    with open(src, "rb") as f:
        f.seek(size - cls.tag_len)
        tag = f.read(cls.tag_len)
    tmp = dst + ".part"
    t0, c0 = time.perf_counter(), time.process_time()
    try:
        with open(src, "rb") as fi, open(tmp, "wb") as fo:
            cls.decrypt(fi, fo, hdr_raw, hdr, ct_start, ct_len, tag, enc_key, mac_key, chunk_size)
        if os.path.getsize(tmp) != hdr.get("orig_size"):
            raise FormatError("розмір відновленого файлу не збігається з заголовком")
        os.replace(tmp, dst)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return {"mode": mode, "in_size": size, "out_size": os.path.getsize(dst),
            "seconds": time.perf_counter() - t0, "cpu_seconds": time.process_time() - c0,
            "tag_valid": True}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

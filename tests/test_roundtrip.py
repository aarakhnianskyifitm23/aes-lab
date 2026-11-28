"""Автотести: python -m unittest discover -s tests -v   (або pytest)"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
import logger_setup as L
from crypto_aes import (EncryptionParams, encrypt_file, decrypt_file, read_header, sha256_file,
                        IntegrityError, FormatError, ParamError, MODES)
from key_manager import KeyManager, KeyPolicyError, BadPasswordError

PW = "Test-Passw0rd-42"


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.d = cls.tmp.name
        L.set_log_path(os.path.join(cls.d, "t.log"))
        cls.km = KeyManager(os.path.join(cls.d, "ks.json"))
        cls.meta = cls.km.new_key("t1", PW)
        cls.key = cls.km.unlock("t1", PW)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def mk(self, name, data):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data)
        return p


class TestRoundTrip(Base):
    def test_all_modes_and_sizes(self):
        for mode in MODES:
            for size in (0, 1, 15, 16, 17, 4095, 1 << 20, (1 << 20) + 13, 3 * (1 << 20)):
                src = self.mk("s.bin", os.urandom(size))
                enc, dec = src + ".enc", src + ".dec"
                p = EncryptionParams(mode=mode).validate()
                encrypt_file(src, enc, self.key.enc_key, self.key.mac_key, p, self.key.key_id)
                decrypt_file(enc, dec, self.key.enc_key, self.key.mac_key)
                self.assertEqual(sha256_file(src), sha256_file(dec), (mode, size))

    def test_paddings_and_key_sizes(self):
        src = self.mk("p.bin", os.urandom(1000))
        for pad in ("pkcs7", "ansix923"):
            p = EncryptionParams(mode="cbc", padding=pad).validate()
            encrypt_file(src, src + ".e", self.key.enc_key, self.key.mac_key, p)
            decrypt_file(src + ".e", src + ".d", self.key.enc_key, self.key.mac_key)
            self.assertEqual(open(src, "rb").read(), open(src + ".d", "rb").read())
        for bits in (128, 192):
            k = self.km.new_key(f"kb{bits}", PW, bits)
            kk = self.km.unlock(f"kb{bits}", PW)
            self.assertEqual(len(kk.enc_key), bits // 8)
            p = EncryptionParams(mode="gcm", key_bits=bits).validate()
            encrypt_file(src, src + ".e", kk.enc_key, kk.mac_key, p)
            decrypt_file(src + ".e", src + ".d", kk.enc_key, kk.mac_key)

    def test_iv_unique(self):
        src = self.mk("u.bin", b"x" * 100)
        ivs = set()
        for mode in MODES:
            for _ in range(20):
                encrypt_file(src, src + ".e", self.key.enc_key, self.key.mac_key, EncryptionParams(mode=mode))
                ivs.add(read_header(src + ".e")[0]["iv"])
        self.assertEqual(len(ivs), 60)

    def test_header_has_no_secrets(self):
        src = self.mk("h.bin", b"abc")
        encrypt_file(src, src + ".e", self.key.enc_key, self.key.mac_key, EncryptionParams(), self.key.key_id)
        raw = open(src + ".e", "rb").read()
        self.assertNotIn(self.key.enc_key, raw)
        self.assertNotIn(self.key.mac_key, raw)
        self.assertEqual(raw[:4], config.MAGIC)


class TestTamper(Base):
    def _enc(self, mode):
        src = self.mk("t.bin", os.urandom(5000))
        enc = src + f".{mode}.enc"
        encrypt_file(src, enc, self.key.enc_key, self.key.mac_key, EncryptionParams(mode=mode), self.key.key_id)
        return enc

    def test_flip_every_region(self):
        for mode in MODES:
            enc = self._enc(mode)
            blob = open(enc, "rb").read()
            _, raw = read_header(enc)
            for pos in (len(raw) + 10, len(blob) - 1, len(raw) - 20):
                b = bytearray(blob)
                b[pos] ^= 1
                bad = enc + ".bad"
                open(bad, "wb").write(b)
                with self.assertRaises((IntegrityError, FormatError), msg=(mode, pos)):
                    decrypt_file(bad, bad + ".out", self.key.enc_key, self.key.mac_key)
                self.assertFalse(os.path.exists(bad + ".out"))
                self.assertFalse(os.path.exists(bad + ".out.part"))

    def test_truncated_and_garbage(self):
        enc = self._enc("gcm")
        open(enc + ".t", "wb").write(open(enc, "rb").read()[:-3])
        with self.assertRaises((IntegrityError, FormatError)):
            decrypt_file(enc + ".t", enc + ".o", self.key.enc_key, self.key.mac_key)
        open(enc + ".g", "wb").write(b"not an aes file at all")
        with self.assertRaises(FormatError):
            decrypt_file(enc + ".g", enc + ".o", self.key.enc_key, self.key.mac_key)

    def test_wrong_key_detected(self):
        enc = self._enc("cbc")
        with self.assertRaises(IntegrityError):
            decrypt_file(enc, enc + ".o", os.urandom(32), os.urandom(32))


class TestKeys(Base):
    def test_wrong_password(self):
        with self.assertRaises(BadPasswordError):
            self.km.unlock("t1", "Wrong-Passw0rd-1")

    def test_password_policy_and_iterations(self):
        for bad in ("short1", "alllettersnodigits", "1234567890123"):
            with self.assertRaises(KeyPolicyError):
                self.km.new_key("x" + str(len(bad)), bad)
        with self.assertRaises(KeyPolicyError):
            self.km.new_key("lowiter", PW, iterations=100_000)
        with self.assertRaises(KeyPolicyError):
            self.km.new_key("badbits", PW, key_bits=100)

    def test_label_reuse_forbidden(self):
        with self.assertRaises(KeyPolicyError):
            self.km.new_key("t1", PW)

    def test_use_limit_and_revoke(self):
        m = self.km.new_key("lim", PW, max_uses=2)
        self.km.register_use(m["key_id"])
        self.km.register_use(m["key_id"])
        with self.assertRaises(KeyPolicyError):
            self.km.register_use(m["key_id"])
        m2 = self.km.new_key("rev", PW)
        key = self.km.unlock("rev", PW)
        src = self.mk("r.bin", b"data")
        encrypt_file(src, src + ".e", key.enc_key, key.mac_key, EncryptionParams(), key.key_id)
        self.km.revoke(m2["key_id"])
        with self.assertRaises(KeyPolicyError):
            self.km.register_use(m2["key_id"])
        decrypt_file(src + ".e", src + ".d", key.enc_key, key.mac_key)   # старі файли читаються

    def test_rotation(self):
        old = self.km.new_key("rot", PW)
        new = self.km.rotate("rot", "New-Passw0rd-77")
        self.assertEqual(self.km.find(old["key_id"])["status"], "revoked")
        self.assertEqual(self.km.find(old["key_id"])["replaced_by"], new["key_id"])
        self.assertEqual(self.km.find(new["key_id"])["status"], "active")

    def test_keystore_has_no_key_material(self):
        key = self.km.unlock("t1", PW)
        text = open(self.km.path, encoding="utf-8").read()
        self.assertNotIn(key.enc_key.hex(), text)
        self.assertNotIn(key.mac_key.hex(), text)
        self.assertNotIn(PW, text)
        for k in json.loads(text)["keys"]:
            self.assertGreaterEqual(k["iterations"], 200_000)

    def test_key_length_mismatch(self):
        src = self.mk("m.bin", b"abc")
        with self.assertRaises(ParamError):
            encrypt_file(src, src + ".e", self.key.enc_key[:16], self.key.mac_key, EncryptionParams(key_bits=256))


class TestParamsAndLog(Base):
    def test_param_validation(self):
        for kw in ({"mode": "ecb"}, {"key_bits": 100}, {"padding": "zero"}, {"mode": "cbc", "iv_len": 12},
                   {"mode": "gcm", "iv_len": 8}, {"chunk_size": 100}, {"block_bits": 256}):
            with self.assertRaises(ParamError, msg=kw):
                EncryptionParams(**kw).validate()
        EncryptionParams(mode="gcm", iv_len=16).validate()

    def test_log_masks_secrets(self):
        L.log("INFO", "x", "y", password="hunter2hunter2", iv="abcd", key="k", file="f")
        text = open(L.get_log_path(), encoding="utf-8").read()
        self.assertNotIn("hunter2", text)
        self.assertIn('"file": "f"', text)

    def test_log_analysis(self):
        for _ in range(3):
            L.log("WARNING", "key_use", "error", error="BadPasswordError", key_id="k-1")
        L.log("WARNING", "decrypt", "error", error="IntegrityError", tag_valid=False, file="a.enc")
        s = L.analyze()
        levels = [a[0] for a in s["alerts"]]
        self.assertIn("ВИСОКИЙ", levels)
        self.assertIn("СЕРЕДНІЙ", levels)


if __name__ == "__main__":
    unittest.main()

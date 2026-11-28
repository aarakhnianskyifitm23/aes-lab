"""Імітація підміни шифртексту/тегу/заголовка та перевірка виявлення.

  python tamper_demo.py                # повний набір сценаріїв для gcm, cbc, ctr
  python tamper_demo.py --file X.enc --key-label demo   # лише зіпсувати один файл (копія .tampered)
Результат: outputs/tamper_report.md та outputs/tamper_report.json
"""
import argparse
import json
import os
import shutil
import tempfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import config
from crypto_aes import (EncryptionParams, encrypt_file, decrypt_file, read_header,
                        AesLabError, IntegrityError, FormatError)

SAMPLE = ("Конфіденційний звіт: платіж 100 грн отримувачу Іваненко. " * 40).encode("utf-8")


def flip(data, pos, mask=0x01):
    b = bytearray(data)
    b[pos] ^= mask
    return bytes(b)


def scenarios(blob, hdr_len, tag_len):
    n = len(blob)
    ct_mid = hdr_len + max(1, (n - hdr_len - tag_len) // 2)
    return [
        ("зміна 1 біта шифртексту", flip(blob, ct_mid)),
        ("зміна 1 біта тегу/HMAC", flip(blob, n - 1)),
        ("зміна заголовка (поле iv)", flip(blob, blob.find(b'"iv":"') + 8)),
        ("зміна заголовка (поле orig_size/mode)", flip(blob, blob.find(b'"orig_size":') + 12)),
        ("обрізання файлу (без останніх 5 Б)", blob[:-5]),
        ("додавання байтів у кінець", blob + b"\x00" * 7),
        ("перестановка двох блоків шифртексту", blob[:hdr_len] + blob[hdr_len + 16:hdr_len + 32] + blob[hdr_len:hdr_len + 16] + blob[hdr_len + 32:]),
    ]


def run_all(outdir):
    os.makedirs(outdir, exist_ok=True)
    ek, mk = os.urandom(32), os.urandom(32)
    tmp = tempfile.mkdtemp(prefix="tamper_")
    results = []
    try:
        src = os.path.join(tmp, "sample.txt")
        open(src, "wb").write(SAMPLE)
        for mode in ("gcm", "cbc", "ctr"):
            enc = os.path.join(tmp, f"s.{mode}.enc")
            p = EncryptionParams(mode=mode).validate()
            encrypt_file(src, enc, ek, mk, p, "demo")
            blob = open(enc, "rb").read()
            _, raw = read_header(enc)
            tag_len = 16 if mode == "gcm" else 32
            # контрольний розбір без змін
            decrypt_file(enc, os.path.join(tmp, "ok.out"), ek, mk)
            for name, bad in scenarios(blob, len(raw), tag_len):
                bp = os.path.join(tmp, "bad.enc")
                out = os.path.join(tmp, "bad.out")
                open(bp, "wb").write(bad)
                try:
                    decrypt_file(bp, out, ek, mk)
                    verdict, err = "НЕ ВИЯВЛЕНО", ""
                except (IntegrityError, FormatError) as e:
                    verdict, err = "виявлено", type(e).__name__
                except AesLabError as e:
                    verdict, err = "виявлено", type(e).__name__
                leaked = os.path.exists(out) or os.path.exists(out + ".part")
                results.append({"mode": mode, "scenario": name, "result": verdict, "error": err,
                                "output_created": leaked})
                for f in (out, out + ".part"):
                    if os.path.exists(f):
                        os.remove(f)

        # --- освітні демонстрації без автентифікації ---
        key, iv = os.urandom(32), os.urandom(16)
        pt = b"PAY 0100 TO ALICE.PAY 0100 TO ALICE."  # 2 блоки по 16 + хвіст
        pt = pt[:32]
        ct = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        c = ct.update(pt) + ct.finalize()
        mal = bytearray(iv)
        mal[4] ^= ord("0") ^ ord("9")   # змінюємо IV так, щоб "PAY 0100" -> "PAY 9100" у першому блоці
        d = Cipher(algorithms.AES(key), modes.CBC(bytes(mal))).decryptor()
        forged = d.update(c) + d.finalize()
        demo_cbc = {"original": pt[:16].decode(), "after_bitflip_without_mac": forged[:16].decode(errors="replace"),
                    "note": "CBC без MAC: зловмисник змінює IV і передбачувано змінює перший блок відкритого тексту; ніяких помилок немає."}
        nonce = os.urandom(12)
        p1, p2 = b"SECRET-DOCUMENT-A!", b"OTHER-DOCUMENT-BBB"
        c1 = Cipher(algorithms.AES(key), modes.CTR(nonce + b"\0\0\0\0")).encryptor().update(p1)
        c2 = Cipher(algorithms.AES(key), modes.CTR(nonce + b"\0\0\0\0")).encryptor().update(p2)
        xor_c = bytes(a ^ b for a, b in zip(c1, c2))
        xor_p = bytes(a ^ b for a, b in zip(p1, p2))
        demo_nonce = {"c1_xor_c2_equals_p1_xor_p2": xor_c == xor_p,
                      "note": "Повтор nonce у режимах потокового типу (GCM/CTR) з тим самим ключем: XOR шифртекстів = XOR відкритих текстів."}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    det = sum(r["result"] == "виявлено" and not r["output_created"] for r in results)
    lines = ["| Режим | Сценарій | Результат | Помилка | Вихідний файл створено |", "|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['mode'].upper()} | {r['scenario']} | {r['result']} | {r['error']} | {'так' if r['output_created'] else 'ні'} |")
    lines += ["", f"Виявлено: **{det} з {len(results)}**.", "",
              "Освітні демонстрації:", f"- CBC без MAC (bit-flipping): `{demo_cbc['original']}` -> `{demo_cbc['after_bitflip_without_mac']}` без жодної помилки.",
              f"- Повтор nonce (CTR/GCM-подібний потік): C1^C2 == P1^P2 -> {demo_nonce['c1_xor_c2_equals_p1_xor_p2']}."]
    with open(os.path.join(outdir, "tamper_report.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    with open(os.path.join(outdir, "tamper_report.json"), "w", encoding="utf-8") as f:
        json.dump({"results": results, "detected": det, "total": len(results),
                   "cbc_without_mac": demo_cbc, "nonce_reuse": demo_nonce}, f, ensure_ascii=False, indent=2)
    return results, det, demo_cbc, demo_nonce


def tamper_one(path, label):
    hdr, raw = read_header(path)
    data = open(path, "rb").read()
    pos = len(data) - 1 if hdr["mode"] == "gcm" else len(raw) + 1
    out = path + ".tampered"
    open(out, "wb").write(flip(data, pos))
    print(f"зіпсовано 1 біт байта #{pos} -> {out}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--file")
    ap.add_argument("--key-label")
    ap.add_argument("--out", default=config.OUTPUT_DIR)
    a = ap.parse_args()
    if a.file:
        tamper_one(a.file, a.key_label)
    else:
        res, det, dc, dn = run_all(a.out)
        print(open(os.path.join(a.out, "tamper_report.md"), encoding="utf-8").read())

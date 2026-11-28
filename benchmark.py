"""Бенчмарк: python benchmark.py --modes cbc gcm --sizes 1MB 10MB 100MB --repeat 3"""
import argparse
import csv
import os
import shutil
import statistics as st
import tempfile
import time
import tracemalloc

import config
from crypto_aes import EncryptionParams, encrypt_file, decrypt_file, sha256_file
from key_manager import derive_material

NAMES = {"cbc": "CBC+HMAC", "gcm": "GCM", "ctr": "CTR+HMAC"}


def parse_size(s):
    s = s.upper()
    for suf, mul in (("MB", 1 << 20), ("KB", 1 << 10)):
        if s.endswith(suf):
            return int(float(s[:-2]) * mul)
    return int(s)


def make_file(path, size):
    with open(path, "wb") as f:
        left = size
        while left:
            n = min(left, 1 << 20)
            f.write(os.urandom(n))
            left -= n


def run(modes, sizes, repeat, outdir, key_bits=256, quiet=False):
    os.makedirs(outdir, exist_ok=True)
    enc_key, mac_key = os.urandom(key_bits // 8), os.urandom(32)   # бенчмарк не витрачає ліміт ключів keystore
    t0 = time.perf_counter()
    derive_material("Bench-Passw0rd-1", os.urandom(16), config.ITERATIONS, key_bits)
    kdf_ms = (time.perf_counter() - t0) * 1000
    tmp = tempfile.mkdtemp(prefix="aesbench_")
    rows = []
    try:
        for sz in [parse_size(s) for s in sizes]:
            src = os.path.join(tmp, f"src_{sz}.bin")
            make_file(src, sz)
            digest = sha256_file(src)
            for mode in modes:
                params = EncryptionParams(mode=mode, key_bits=key_bits).validate()
                enc, dec = os.path.join(tmp, "x.enc"), os.path.join(tmp, "x.dec")
                first = len(rows)
                for rep in range(1, repeat + 1):
                    e = encrypt_file(src, enc, enc_key, mac_key, params, "bench")
                    d = decrypt_file(enc, dec, enc_key, mac_key)
                    ok = sha256_file(dec) == digest
                    rows.append({"mode": mode, "size_mb": sz / (1 << 20), "repeat": rep,
                                 "enc_s": e["seconds"], "dec_s": d["seconds"],
                                 "enc_cpu": e["cpu_seconds"], "dec_cpu": d["cpu_seconds"],
                                 "overhead": e["overhead"], "ok": ok})
                    if not quiet:
                        print(f"{NAMES[mode]:9} {sz / (1 << 20):6.0f} МБ  #{rep}: enc {e['seconds']:.3f}s  dec {d['seconds']:.3f}s  ok={ok}")
                # пік пам'яті Python-об'єктів: окремий прогін, щоб tracemalloc не спотворював час
                tracemalloc.start()
                encrypt_file(src, enc, enc_key, mac_key, params, "bench")
                decrypt_file(enc, dec, enc_key, mac_key)
                peak = tracemalloc.get_traced_memory()[1]
                tracemalloc.stop()
                for r in rows[first:]:
                    r["peak_mem_mb"] = peak / (1 << 20)
            for f in os.listdir(tmp):
                os.remove(os.path.join(tmp, f))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    fields = ["mode", "size_mb", "repeat", "enc_s", "dec_s", "enc_cpu", "dec_cpu", "overhead", "peak_mem_mb", "ok"]
    with open(os.path.join(outdir, "bench.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: (round(v, 5) if isinstance(v, float) else v) for k, v in r.items()})

    summary = []
    for sz in sorted({r["size_mb"] for r in rows}):
        for mode in modes:
            g = [r for r in rows if r["mode"] == mode and r["size_mb"] == sz]
            m = lambda k: st.mean(r[k] for r in g)
            summary.append({"mode": mode, "size_mb": sz, "enc_s": m("enc_s"), "dec_s": m("dec_s"),
                            "enc_mbs": sz / m("enc_s"), "dec_mbs": sz / m("dec_s"),
                            "enc_cpu": m("enc_cpu"), "dec_cpu": m("dec_cpu"), "mem": g[0]["peak_mem_mb"],
                            "overhead": g[0]["overhead"], "ok": all(r["ok"] for r in g)})
    lines = [f"Ключ AES-{key_bits}, повторів: {repeat}, шматок {config.CHUNK_SIZE >> 20} МіБ; "
             f"PBKDF2 ({config.ITERATIONS} ітер.): {kdf_ms:.0f} мс", "",
             "| Режим | МБ | Шифрування, с (МБ/с) | Розшифрування, с (МБ/с) | CPU шифр./розшифр., с | Пам'ять, МБ | Накладні, Б | OK |",
             "|---|---:|---:|---:|---:|---:|---:|:-:|"]
    for s in summary:
        lines.append(f"| {NAMES[s['mode']]} | {s['size_mb']:.0f} | {s['enc_s']:.4f} ({s['enc_mbs']:.1f}) | "
                     f"{s['dec_s']:.4f} ({s['dec_mbs']:.1f}) | {s['enc_cpu']:.3f} / {s['dec_cpu']:.3f} | "
                     f"{s['mem']:.2f} | {s['overhead']} | {'так' if s['ok'] else 'НІ'} |")
    with open(os.path.join(outdir, "bench.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(1, 2, figsize=(9, 3.6))
        for i, key in enumerate(("enc_mbs", "dec_mbs")):
            for mode in modes:
                g = [s for s in summary if s["mode"] == mode]
                ax[i].plot([s["size_mb"] for s in g], [s[key] for s in g], marker="o", label=NAMES[mode])
            ax[i].set_xscale("log")
            ax[i].set_xlabel("Розмір файлу, МБ")
            ax[i].set_ylabel("МБ/с")
            ax[i].set_title("Шифрування" if i == 0 else "Розшифрування")
            ax[i].grid(alpha=.3)
        ax[0].legend()
        fig.tight_layout()
        fig.savefig(os.path.join(outdir, "bench.png"), dpi=150)
    except Exception:
        pass
    return summary, kdf_ms


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--modes", nargs="+", default=["cbc", "gcm", "ctr"], choices=["cbc", "gcm", "ctr"])
    ap.add_argument("--sizes", nargs="+", default=["1MB", "10MB", "100MB"])
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--bits", type=int, default=256)
    ap.add_argument("--out", default=config.OUTPUT_DIR)
    a = ap.parse_args()
    run(a.modes, a.sizes, a.repeat, a.out, a.bits)
    print(open(os.path.join(a.out, "bench.md"), encoding="utf-8").read())

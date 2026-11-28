"""Консольний застосунок AES-Lab (REPL або пакетний режим -c).

Приклади:
  python aes_cli.py                                   # інтерактивний режим
  python aes_cli.py -c "key use demo" -c "encrypt data/sample.txt"   # пакетний режим
Пароль запитується приховано (getpass); для автоматизації можна задати змінну AESLAB_PASSWORD.
"""
import argparse
import getpass
import json
import os
import shlex

import config
import logger_setup as L
from crypto_aes import (EncryptionParams, MODES, AesLabError, IntegrityError, ParamError,
                        encrypt_file, decrypt_file, read_header)
from key_manager import KeyManager, KeyPolicyError, BadPasswordError

HELP = """Команди:
  key new <label> [--bits 128|192|256] [--max-uses N] [--days N]   створити ключ (пароль вводиться приховано)
  key list | key use <label|id> | key lock
  key rotate <label|id> | key revoke <label|id>  (також: key revoke --id <id>)
  mode <gcm|cbc|ctr>            змінити режим без перезапуску
  set padding <pkcs7|ansix923> | set ivlen <N> | set chunk <байти> | set keybits <128|192|256>
  status                        поточні параметри й ключ
  encrypt <in> [out]            шифрувати (за замовчуванням out = in.enc)
  decrypt <in> [out]            розшифрувати (режим береться із заголовка)
  info <file>                   показати заголовок контейнера
  tamper <in> [out]             створити копію з одним зміненим бітом (імітація підміни)
  logs summary | logs tail [N]  аналіз журналу
  bench [розміри...]            короткий бенчмарк (повний: python benchmark.py)
  help | exit"""


def get_password(prompt, env_ok=True):
    if env_ok and os.environ.get("AESLAB_PASSWORD"):
        return os.environ["AESLAB_PASSWORD"]
    return getpass.getpass(prompt)


class Session:
    def __init__(self, keystore=config.KEYSTORE_PATH):
        self.km = KeyManager(keystore)
        self.params = EncryptionParams()
        self.key = None

    def _err(self, op, e, **kw):
        lvl = "WARNING" if isinstance(e, (IntegrityError, BadPasswordError, KeyPolicyError)) else "ERROR"
        L.log(lvl, op, "error", error=type(e).__name__, **kw)
        return f"ПОМИЛКА [{type(e).__name__}]: {e}"

    @staticmethod
    def _ident(args):
        if "--id" in args:
            return args[args.index("--id") + 1]
        pos = [a for a in args if not a.startswith("--")]
        return pos[0] if pos else None

    @staticmethod
    def _opt(args, name, cast, default):
        return cast(args[args.index(name) + 1]) if name in args else default

    def cmd_key(self, a):
        if not a:
            return "key new|list|use|lock|rotate|revoke"
        sub, rest = a[0], a[1:]
        if sub == "new":
            label = self._ident(rest)
            if not label:
                return "key new <label>"
            bits = self._opt(rest, "--bits", int, config.DEFAULT_KEY_BITS)
            mu = self._opt(rest, "--max-uses", int, config.DEFAULT_MAX_USES)
            days = self._opt(rest, "--days", int, config.DEFAULT_VALID_DAYS)
            pw = get_password("Пароль для нового ключа: ")
            if not os.environ.get("AESLAB_PASSWORD") and get_password("Повторіть пароль: ", False) != pw:
                return "ПОМИЛКА: паролі не збігаються"
            try:
                m = self.km.new_key(label, pw, bits, max_uses=mu, valid_days=days)
            except AesLabError as e:
                return self._err("key_new", e, label=label)
            L.log("INFO", "key_new", "finish", key_id=m["key_id"], key_bits=bits, iterations=m["iterations"], max_uses=mu)
            return (f"Створено ключ {m['key_id']} (label={label}, AES-{bits}, PBKDF2 {m['iterations']} ітер., "
                    f"max_uses={mu}, діє до {m['expires_at']}). Самого ключа на диску немає.")
        if sub == "list":
            rows = self.km.list_keys()
            if not rows:
                return "(ключів немає)"
            return "\n".join(f"{k['key_id']}  {k['label']:<12} AES-{k['key_bits']}  {k['effective_status']:<9} "
                             f"uses {k['uses']}/{k['max_uses']}  до {k['expires_at']}" for k in rows)
        if sub == "use":
            ident = self._ident(rest)
            if not ident:
                return "key use <label|id>"
            try:
                pw = get_password(f"Пароль до ключа {ident}: ")
                self.key = self.km.unlock(ident, pw)
            except AesLabError as e:
                return self._err("key_use", e, key_id=ident)
            self.params.key_bits = self.key.key_bits
            L.log("INFO", "key_use", "finish", key_id=self.key.key_id)
            return f"Ключ {self.key.key_id} ({self.key.label}) розблоковано в пам'яті; AES-{self.key.key_bits}"
        if sub == "lock":
            self.key = None
            L.log("INFO", "key_lock", "finish")
            return "Ключ вилучено з пам'яті"
        if sub == "revoke":
            ident = self._ident(rest)
            try:
                m = self.km.revoke(ident)
            except (AesLabError, TypeError) as e:
                return self._err("key_revoke", e, key_id=ident)
            L.log("WARNING", "key_revoke", "finish", key_id=m["key_id"])
            return f"Ключ {m['key_id']} відкликано: шифрувати заборонено, розшифрування старих файлів можливе"
        if sub == "rotate":
            ident = self._ident(rest)
            try:
                pw = get_password("Пароль для НОВОГО ключа: ")
                m = self.km.rotate(ident, pw)
            except (AesLabError, TypeError) as e:
                return self._err("key_rotate", e, key_id=ident)
            L.log("INFO", "key_rotate", "finish", key_id=ident, new_key_id=m["key_id"])
            return f"Ротація: старий ключ відкликано, створено {m['key_id']} ({m['label']}). Виконайте key use {m['label']}"
        return "невідома підкоманда key"

    def cmd_mode(self, a):
        if not a:
            return f"режим: {self.params.mode}; доступні: {', '.join(MODES)}"
        old = self.params.mode
        p = EncryptionParams(**{**self.params.__dict__, "mode": a[0], "iv_len": None})
        try:
            p.validate()
        except ParamError as e:
            return self._err("mode_change", e)
        self.params = p
        L.log("INFO", "mode_change", "finish", old=old, new=a[0])
        return f"режим {old} -> {a[0]} (без перезапуску)"

    def cmd_set(self, a):
        if len(a) != 2:
            return "set padding|ivlen|chunk|keybits <значення>"
        k, v = a
        p = EncryptionParams(**self.params.__dict__)
        try:
            if k == "padding":
                p.padding = v
            elif k == "ivlen":
                p.iv_len = int(v)
            elif k == "chunk":
                p.chunk_size = int(v)
            elif k == "keybits":
                p.key_bits = int(v)
                if self.key and p.key_bits != self.key.key_bits:
                    raise ParamError(f"розблокований ключ має {self.key.key_bits} біт; створіть інший (key new --bits {v})")
            else:
                return "невідомий параметр"
            p.validate()
        except (ParamError, ValueError) as e:
            return self._err("set_param", e, param=k)
        self.params = p
        L.log("INFO", "set_param", "finish", param=k, value=v)
        return f"{k} = {v}"

    def cmd_status(self, a):
        d = self.params.describe()
        k = f"{self.key.key_id} ({self.key.label}, AES-{self.key.key_bits})" if self.key else "не розблоковано"
        return (f"ключ: {k}\nрежим: {d['mode']}  padding: {d['padding'] if d['mode'] == 'cbc' else '-'}  "
                f"IV: {d['iv_len']} Б  блок: {d['block_bits']} біт  chunk: {d['chunk_size']} Б  key_bits: {d['key_bits']}")

    def cmd_encrypt(self, a):
        if not a:
            return "encrypt <in> [out]"
        src, dst = a[0], (a[1] if len(a) > 1 else a[0] + ".enc")
        if not self.key:
            return self._err("encrypt", KeyPolicyError("спершу розблокуйте ключ: key use <label>"), file=src)
        L.log("INFO", "encrypt", "start", file=src, mode=self.params.mode, key_id=self.key.key_id)
        try:
            if not os.path.isfile(src):
                raise FileNotFoundError(f"файл не знайдено: {src}")   # ліміт ключа не витрачається
            self.km.register_use(self.key.key_id)
            st = encrypt_file(src, dst, self.key.enc_key, self.key.mac_key, self.params, self.key.key_id)
        except (AesLabError, OSError) as e:
            return self._err("encrypt", e, file=src, mode=self.params.mode, key_id=self.key.key_id)
        L.log("INFO", "encrypt", "finish", file=src, out=dst, mode=st["mode"], size=st["in_size"],
              seconds=round(st["seconds"], 4), key_id=self.key.key_id)
        return f"Зашифровано {src} -> {dst} ({st['mode']}, {st['in_size']} -> {st['out_size']} Б, {st['seconds']:.3f} с)"

    def cmd_decrypt(self, a):
        if not a:
            return "decrypt <in> [out]"
        src = a[0]
        dst = a[1] if len(a) > 1 else (src[:-4] if src.endswith(".enc") else src + ".dec")
        hdr = {}
        try:
            hdr, _ = read_header(src)
            if not self.key or self.key.key_id != hdr.get("key_id"):
                raise KeyPolicyError(f"файл зашифровано ключем {hdr.get('key_id')}: виконайте key use для цього ключа")
            L.log("INFO", "decrypt", "start", file=src, mode=hdr.get("mode"), key_id=hdr.get("key_id"))
            st = decrypt_file(src, dst, self.key.enc_key, self.key.mac_key, self.params.chunk_size)
        except IntegrityError as e:
            return self._err("decrypt", e, file=src, tag_valid=False, mode=hdr.get("mode"))
        except (AesLabError, OSError) as e:
            return self._err("decrypt", e, file=src)
        L.log("INFO", "decrypt", "finish", file=src, out=dst, mode=st["mode"], size=st["out_size"],
              seconds=round(st["seconds"], 4), tag_valid=True)
        return f"Розшифровано {src} -> {dst} ({st['mode']}, тег/HMAC коректний, {st['seconds']:.3f} с)"

    def cmd_info(self, a):
        try:
            hdr, raw = read_header(a[0])
        except (AesLabError, IndexError) as e:
            return self._err("info", e)
        lines = [f"{k:<10}: {v}" for k, v in hdr.items()]
        return "\n".join(lines + [f"{'розмір':<10}: {os.path.getsize(a[0])} Б (заголовок {len(raw)} Б)"])

    def cmd_tamper(self, a):
        if not a:
            return "tamper <in> [out]"
        src = a[0]
        dst = a[1] if len(a) > 1 else src + ".tampered"
        try:
            hdr, raw = read_header(src)
            with open(src, "rb") as f:
                data = bytearray(f.read())
        except (AesLabError, OSError) as e:
            return self._err("tamper_sim", e)
        gcm = hdr.get("mode") == "gcm"
        pos = len(data) - 1 if gcm else len(raw) + 1
        data[pos] ^= 0x01
        with open(dst, "wb") as f:
            f.write(data)
        L.log("WARNING", "tamper_sim", "finish", file=src, out=dst, position=pos)
        return f"Створено {dst}: змінено 1 біт байта #{pos} ({'тег GCM' if gcm else 'шифртекст'})"

    def cmd_logs(self, a):
        if a and a[0] == "tail":
            n = int(a[1]) if len(a) > 1 else 10
            return "\n".join(json.dumps(r, ensure_ascii=False) for r in L.read_log()[-n:]) or "(журнал порожній)"
        s = L.analyze()
        lines = [f"Записів: {s['total']}"] + [f"  {k}: {v}" for k, v in s["by_op_event"].items()]
        lines.append("Помилки: " + (", ".join(f"{k}={v}" for k, v in s["errors"].items()) or "немає"))
        lines += [f"[{lvl}] {msg}" for lvl, msg in s["alerts"]] or ["Ознак інцидентів немає"]
        return "\n".join(lines)

    def cmd_bench(self, a):
        import benchmark
        benchmark.run(["cbc", "gcm"], a or ["1MB", "10MB"], 1, config.OUTPUT_DIR, self.params.key_bits)
        return "Результати: outputs/bench.csv, outputs/bench.md"

    def execute(self, line):
        try:
            parts = shlex.split(line)
        except ValueError as e:
            return f"синтаксична помилка: {e}"
        if not parts:
            return ""
        cmd, a = parts[0].lower(), parts[1:]
        if cmd in ("help", "?"):
            return HELP
        fn = {"key": self.cmd_key, "mode": self.cmd_mode, "set": self.cmd_set, "status": self.cmd_status,
              "encrypt": self.cmd_encrypt, "enc": self.cmd_encrypt, "decrypt": self.cmd_decrypt, "dec": self.cmd_decrypt,
              "info": self.cmd_info, "tamper": self.cmd_tamper, "logs": self.cmd_logs, "bench": self.cmd_bench}.get(cmd)
        return fn(a) if fn else f"невідома команда '{cmd}' (help)"


def main():
    ap = argparse.ArgumentParser(description="AES-Lab: шифрування файлів AES (GCM, CBC+HMAC, CTR+HMAC)")
    ap.add_argument("-c", dest="cmds", action="append", help="виконати команду (можна повторювати)")
    ap.add_argument("--keystore", default=config.KEYSTORE_PATH)
    ap.add_argument("--log", default=config.LOG_PATH)
    args = ap.parse_args()
    L.set_log_path(args.log)
    s = Session(args.keystore)
    if args.cmds:
        for c in args.cmds:
            print(f"aes> {c}")
            print(s.execute(c))
        return
    print("AES-Lab. help - список команд, exit - вихід.")
    while True:
        try:
            line = input(f"[{s.params.mode}{'|' + s.key.label if s.key else ''}]> ")
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if line.strip() in ("exit", "quit"):
            break
        out = s.execute(line)
        if out:
            print(out)


if __name__ == "__main__":
    main()

# AES-Lab: симетричне шифрування файлів (ЛР №4-5)

Навчальний проєкт: шифрування файлів AES у режимах **GCM**, **CBC + HMAC-SHA256** (encrypt-then-MAC) та **CTR + HMAC** (освітній),
керування ключами через **PBKDF2-HMAC-SHA256**, JSON-журналювання, бенчмарки та імітація підміни даних.
Дисципліна: «Прикладні аспекти програмування в системах інформаційної та кібербезпеки», Київський столичний університет імені Бориса Грінченка.

> Демо-код для навчання. Для промислового використання потрібен аудит; див. розділ «Обмеження».

## Вимоги та встановлення
Python 3.10+ і бібліотека `cryptography` (`matplotlib` потрібна лише для графіка бенчмарку).
```bash
pip install -r requirements.txt
```

## Швидкий старт
```bash
python aes_cli.py                       # інтерактивний режим (пароль вводиться приховано)
```
```text
[gcm]> key new demo            # створити ключ (пароль >= 10 символів, літери+цифри)
[gcm]> key use demo            # розблокувати ключ у пам'яті
[gcm]> encrypt data/sample.txt outputs/sample.enc
[gcm]> mode cbc                # змінити режим БЕЗ перезапуску
[gcm]> set padding ansix923
[cbc|demo]> decrypt outputs/sample.enc outputs/sample.dec    # режим береться із заголовка файлу
[gcm]> tamper outputs/sample.enc outputs/sample.bad          # імітація підміни
[gcm]> decrypt outputs/sample.bad outputs/x                  # -> IntegrityError
[gcm]> logs summary
```
Пакетний режим (для скриптів; пароль можна передати змінною `AESLAB_PASSWORD`, лише для демо):
```bash
python aes_cli.py -c "key use demo" -c "encrypt data/sample.txt"
./demo.sh                                   # повний демонстраційний сценарій -> outputs/demo_session.txt
python benchmark.py --modes cbc gcm --sizes 1MB 10MB 100MB --repeat 3    # -> outputs/bench.csv, bench.md, bench.png
python tamper_demo.py                       # -> outputs/tamper_report.md / .json
python -m unittest discover -s tests -v     # 17 автотестів
```

## Структура
| Файл | Призначення |
|---|---|
| `aes_cli.py` | консольний застосунок (REPL + пакетний режим), зміна режиму без перезапуску |
| `crypto_aes.py` | GCM, CBC+HMAC, CTR+HMAC; реєстр режимів `MODES` (розширюваність); `EncryptionParams`; формат контейнера |
| `key_manager.py` | PBKDF2, HKDF, `keystore.json`, ліміти використання, revoke/rotate |
| `logger_setup.py` | JSON-журнал, маскування секретів, аналіз журналу |
| `benchmark.py` | час, МБ/с, CPU, пам'ять, накладні витрати -> CSV/MD/PNG |
| `tamper_demo.py` | 21 сценарій підміни + освітні демонстрації (CBC без MAC, повтор nonce) |
| `config.py` | параметри за замовчуванням |
| `data/`, `logs/`, `outputs/` | вхідні дані, журнали, результати запусків |
| `tests/test_roundtrip.py` | автотести |

## Формат контейнера
```
MAGIC "AESL" (4) | HDRLEN (2, big-endian) | HEADER (JSON) | CIPHERTEXT | TAG (GCM, 16 Б) або HMAC-SHA256 (32 Б)
HEADER: v, mode, key_bits, key_id, iv, padding, orig_size, created
```
Байти заголовка входять до AAD (GCM) або до даних HMAC (CBC/CTR), тому змінити їх непомітно неможливо.
Розшифрування пишеться у тимчасовий файл `.part` і перейменовується лише після успішної перевірки.

## Ключі та життєвий цикл
1. Пароль перевіряється (>= 10 символів, літери й цифри).
2. `salt` = 16 випадкових байтів (`os.urandom`), PBKDF2-HMAC-SHA256, 310 000 ітерацій (менше 200 000 відхиляється) -> майстер-ключ 32 Б.
3. HKDF розділяє його на ключ шифрування (128/192/256 біт, довжина перевіряється), окремий ключ HMAC (256 біт) та контрольне значення пароля `kcv`.
4. У `keystore.json` лише метадані: `key_id, label, kdf, iterations, salt, kcv, key_bits, created_at, expires_at, uses, max_uses, status`. Ключів на диску немає.
5. Ключ активний, поки `status=active`, не минув строк (90 днів) і `uses < max_uses` (10). Кожне шифрування збільшує `uses`.
6. `key revoke` / `key rotate`: шифрувати відкликаним ключем заборонено (`KeyPolicyError`), розшифрувати старі файли можна.
7. IV/nonce завжди випадковий (GCM 12 Б, CBC/CTR 16 Б); задати вручну неможливо.

## Журнал
`logs/aes_lab.log` - JSON Lines: `ts, level, op, event(start|finish|error), file, mode, size, seconds, tag_valid, error`.
Паролі, ключі, IV/nonce, salt у журнал не потрапляють (маскуються). Аналіз: `logs summary` / `logs tail N`.

## Обмеження
Ключі в пам'яті Python неможливо гарантовано затерти; тег не захищає від підстановки старої справжньої версії файлу (rollback);
PBKDF2 слабший за Argon2id/scrypt; у промислових системах ключі зберігають у KMS/HSM.

## Публікація на GitHub
```bash
git init && git add . && git commit -m "ЛР 4-5: AES-Lab"
git branch -M main
git remote add origin https://github.com/<ваш-логін>/aes-lab.git
git push -u origin main
```

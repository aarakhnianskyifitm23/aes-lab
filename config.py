"""Параметри за замовчуванням (ЛР №4-5, AES)."""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# --- KDF / ключі ---------------------------------------------------------
KDF_NAME = "PBKDF2-HMAC-SHA256"
ITERATIONS = 310_000          # демо-значення з методички
MIN_ITERATIONS = 200_000      # нижче - відхиляється
SALT_BYTES = 16
MASTER_BYTES = 32
MAC_KEY_BYTES = 32
KEY_BITS_ALLOWED = (128, 192, 256)
DEFAULT_KEY_BITS = 256
MIN_PASSWORD_LEN = 10
DEFAULT_MAX_USES = 10         # після цього ключ не можна використати для шифрування
DEFAULT_VALID_DAYS = 90       # строк дії ключа

# --- Контейнер -----------------------------------------------------------
MAGIC = b"AESL"
FORMAT_VERSION = 1
BLOCK_BITS = 128              # AES завжди має блок 128 біт
IV_GCM_DEFAULT = 12
IV_BLOCK = 16
CHUNK_SIZE = 1024 * 1024      # потокова обробка шматками по 1 МіБ
MAX_HEADER = 4096

# --- Шляхи ----------------------------------------------------------------
KEYSTORE_PATH = os.path.join(BASE_DIR, "keystore.json")
LOG_PATH = os.path.join(BASE_DIR, "logs", "aes_lab.log")
OUTPUT_DIR = os.path.join(BASE_DIR, "outputs")

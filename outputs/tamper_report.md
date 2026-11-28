| Режим | Сценарій | Результат | Помилка | Вихідний файл створено |
|---|---|---|---|---|
| GCM | зміна 1 біта шифртексту | виявлено | IntegrityError | ні |
| GCM | зміна 1 біта тегу/HMAC | виявлено | IntegrityError | ні |
| GCM | зміна заголовка (поле iv) | виявлено | IntegrityError | ні |
| GCM | зміна заголовка (поле orig_size/mode) | виявлено | IntegrityError | ні |
| GCM | обрізання файлу (без останніх 5 Б) | виявлено | IntegrityError | ні |
| GCM | додавання байтів у кінець | виявлено | IntegrityError | ні |
| GCM | перестановка двох блоків шифртексту | виявлено | IntegrityError | ні |
| CBC | зміна 1 біта шифртексту | виявлено | IntegrityError | ні |
| CBC | зміна 1 біта тегу/HMAC | виявлено | IntegrityError | ні |
| CBC | зміна заголовка (поле iv) | виявлено | IntegrityError | ні |
| CBC | зміна заголовка (поле orig_size/mode) | виявлено | IntegrityError | ні |
| CBC | обрізання файлу (без останніх 5 Б) | виявлено | FormatError | ні |
| CBC | додавання байтів у кінець | виявлено | FormatError | ні |
| CBC | перестановка двох блоків шифртексту | виявлено | IntegrityError | ні |
| CTR | зміна 1 біта шифртексту | виявлено | IntegrityError | ні |
| CTR | зміна 1 біта тегу/HMAC | виявлено | IntegrityError | ні |
| CTR | зміна заголовка (поле iv) | виявлено | IntegrityError | ні |
| CTR | зміна заголовка (поле orig_size/mode) | виявлено | IntegrityError | ні |
| CTR | обрізання файлу (без останніх 5 Б) | виявлено | IntegrityError | ні |
| CTR | додавання байтів у кінець | виявлено | IntegrityError | ні |
| CTR | перестановка двох блоків шифртексту | виявлено | IntegrityError | ні |

Виявлено: **21 з 21**.

Освітні демонстрації:
- CBC без MAC (bit-flipping): `PAY 0100 TO ALIC` -> `PAY 9100 TO ALIC` без жодної помилки.
- Повтор nonce (CTR/GCM-подібний потік): C1^C2 == P1^P2 -> True.

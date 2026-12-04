# ЛР6. Захищений обмін через TLS

Python 3.10+. Підготовка й перевірка:

    python -m unittest -v

Python 3.10+, OpenSSL. Створіть локальний самопідписаний сертифікат із SAN, приватний ключ не публікуйте:

    umask 077
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout server.key -out server.crt
    python tls_demo.py user demo local-accounts.json
    python tls_demo.py server server.crt server.key local-accounts.json
    python tls_demo.py client server.crt demo 'Вітання'

Клієнт перевіряє ланцюг довіри і SAN до надсилання пароля. Сервер вимагає TLS 1.2 або новіший, а конкретний набір шифрів і версію заносить до JSONL. TLS забезпечує цілісність записів; пароль перевіряється Scrypt із випадковою сіллю. Коди: 200 для успіху, 401 для відмови, 400 для некоректного запиту; відкриті дані та пароль до журналу не потрапляють. У server.jsonl шукайте повтори auth.fail за користувачем/IP; у client.jsonl - certificate.invalid. Тест перевіряє обидві ситуації й успішний обмін.

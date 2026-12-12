"""
Classical ciphers, written by hand because they are the lab exercises.

Every module exposes the common cipher contract:
    encrypt(text, **key) -> str
    decrypt(text, **key) -> str
    explain(text, mode, **key) -> list[{"title", "detail", "data"}]

Invalid keys raise ValueError with a clear human message.
All of these ciphers are "Educational — not secure".
"""

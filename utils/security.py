import secrets

def generate_file_key() -> bytes:
    return secrets.token_bytes(32)

def generate_token() -> str:
    return secrets.token_urlsafe(32)

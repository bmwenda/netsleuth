import chardet


def decode_payload(payload: bytes) -> str:
    encoding = chardet.detect(payload).get('encoding')
    decoded = payload.decode(encoding or 'utf-8', errors='ignore')

    return decoded

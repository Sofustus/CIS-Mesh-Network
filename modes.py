import hmac, hashlib

BLOCK = 32  # SHA-256 output size in bytes

def block(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))  

def ofb(data, key, iv):  # the same function encrypts and decrypts
    out, o = b"", iv
    for i in range(0, len(data), BLOCK):
        o = block(key, o)
        out += xor(data[i:i+BLOCK], o)
    return out

def cfb_encrypt(data, key, iv):
    out, prev = b"", iv
    for i in range(0, len(data), BLOCK):
        c = xor(data[i:i+BLOCK], block(key, prev))
        out += c
        prev = c
    return out

def cfb_decrypt(data, key, iv):
    out, prev = b"", iv
    for i in range(0, len(data), BLOCK):
        chunk = data[i:i+BLOCK]
        out += xor(chunk, block(key, prev))
        prev = chunk
    return out
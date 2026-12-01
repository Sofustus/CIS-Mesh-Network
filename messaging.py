import secrets
import RSA
import modes

 # yes we solely use rsa to encrypt the session key, and then use a symmetric cipher to encrypt the actual message.
def encrypt_message(text, e, n, mode):
    key = secrets.token_bytes(32)
    iv = secrets.token_bytes(32)
    data = text.encode('utf-8')
    if mode == "OFB":
        ct = modes.ofb(data, key, iv)
    elif mode == "CFB":
        ct = modes.cfb_encrypt(data, key, iv)
    else:
        raise ValueError("mode must be OFB or CFB")
    ek = RSA.encrypt(int.from_bytes(key, 'big'), e, n)   # only K goes through rsa
    return {"mode": mode, "ek": ek, "iv": iv, "ct": ct}

def decrypt_message(packet, d, n):
    key = RSA.decrypt(packet["ek"], d, n).to_bytes(32, 'big') 
    if packet["mode"] == "OFB":
        data = modes.ofb(packet["ct"], key, packet["iv"])
    elif packet["mode"] == "CFB":
        data = modes.cfb_decrypt(packet["ct"], key, packet["iv"])
    else:
        raise ValueError("mode must be OFB or CFB")
    return data.decode('utf-8')

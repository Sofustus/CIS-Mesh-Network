# get key size from user
#use miller rabin primality test to generate prime number
#make the private key and public key
#encrypt and decrypt the message using the keys
# show the encrypted and decrypted message

import random
import secrets
secret = secrets.SystemRandom()

def square_and_multiply(base, exponent, modulus):
    result = 1
    base = base % modulus
    while exponent > 0:
        if (exponent % 2) == 1:
            result = (result * base) % modulus
        exponent = exponent >> 1
        base = (base * base) % modulus
    return result

def miller_rabin(n, k=20):
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(k):
        a = random.randint(2, n - 2)
        x = square_and_multiply(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = square_and_multiply(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True



def prime_generation(key_size):
    total = 0
    while True:
        p = secret.getrandbits(key_size)
        p |= (1 << (key_size - 1)) | 1
        if miller_rabin(p):
            # print(f"Generated prime number p: {p}")
            # print(f"Total attempts to generate prime: {total}")
            return p
        else: 
            total += 1

def gcd(a, b):
    while b != 0:
        a, b = b, a % b
    return a

def mod_inverse(e, phi):
    original_phi = phi
    x0, x1 = 0, 1
    if phi == 1:
        return 0
    while e > 1:
        q = e // phi
        e, phi = phi, e % phi
        x0, x1 = x1 - q * x0, x0
    if x1 < 0:
        x1 += original_phi
    return x1



def generate_keys(key_size):
    e = 65537
    while True:
        p = prime_generation(key_size)
        q = prime_generation(key_size)
        phi = (p - 1) * (q - 1)
        if p != q and gcd(e, phi) == 1:
            break
    n = p * q
    d = mod_inverse(e, phi)

    return (e, d, n)

# print(generate_keys(256))

# i need to split the message into chunks 64 bits long and then encrypt each chunk separately. It also needs to pad the message with zeros to make it a multiple of 64 bits long
def message_preprocessing(message):
    message_bytes = message.encode('utf-8')
    message_int = int.from_bytes(message_bytes, 'big')
    message_bin = bin(message_int)[2:]
    message_bin = message_bin.zfill((len(message_bin) + 63) // 64 * 64)
    chunks = [message_bin[i:i + 64] for i in range(0, len(message_bin), 64)]
    return chunks

def message_to_int(message):
    content = int.from_bytes(message.encode('utf-8'), 'big')
    return content

def int_to_message(content):
    message = content.to_bytes((content.bit_length() + 7) // 8, 'big').decode('utf-8')
    return message

#encrypt and decrypt fuctions
def encrypt(message, e, n):
    if message >= n:
        raise ValueError("message too large for key")
    return square_and_multiply(message, e, n)

def decrypt(ciphertext, d, n):
    return square_and_multiply(ciphertext, d, n)


#sample loop to show how it works 
# def main():
#     e, d, n = generate_keys(256)
#     print(f"Public key: (e={e}, n={n})")
#     print(f"Private key: (d={d}, n={n})")
#     int_message = message_to_int("hello world")
#     print(int_message)
#     cyphertext = encrypt(int_message, e, n)
#     print(f"Encrypted message: {cyphertext}")
#     message_int = decrypt(cyphertext, d, n)
#     print(f"Decrypted message: {message_int}")
#     message = int_to_message(message_int)
#     print(message)

# main()

# print(message_preprocessing("hello world, born not to die but to live, and to live forever."))
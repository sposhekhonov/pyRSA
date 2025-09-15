import asn1
from math import gcd
from random import randint

from hashlib import sha256 as SHA256
from base64 import b64encode, b64decode

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
from Crypto.Util.number import getPrime, inverse

from pyasn1.type.univ import Sequence, Set, OctetString, Integer
from pyasn1.type.namedtype import NamedType, NamedTypes
from pyasn1.codec.ber.encoder import encode


# ASN1 parse
def parse(decoder, params):
    while not decoder.eof():
        try:
            tag = decoder.peek()
            if tag.nr == asn1.Numbers.Null:
                break
            if tag.typ == asn1.Types.Primitive:
                tag, value = decoder.read()
                if tag.nr == asn1.Numbers.Integer:
                    params.append(value)
            else:
                decoder.enter()
                params = parse(decoder, params)
                decoder.leave()
        except asn1.Error:
            break
    return params


# ciphertext to ASN1
def cipher_to_asn(n, e, c, len, encrypted, iv):
    encoder = asn1.Encoder()
    encoder.start()

    encoder.enter(asn1.Numbers.Sequence)  # header
    encoder.enter(asn1.Numbers.Set)  # key's set
    encoder.enter(asn1.Numbers.Sequence)  # RSA key

    encoder.write(b'\x00\x01', asn1.Numbers.OctetString)  # RSA identifier
    encoder.write('RSA', asn1.Numbers.UTF8String)  # key identifier

    encoder.enter(asn1.Numbers.Sequence)  # public key
    encoder.write(n, asn1.Numbers.Integer)  # n
    encoder.write(e, asn1.Numbers.Integer)  # e
    encoder.leave()

    encoder.enter(asn1.Numbers.Sequence)  # cryptosystem parameters
    encoder.leave()

    encoder.enter(asn1.Numbers.Sequence)  # encoded RSA data
    encoder.write(c, asn1.Numbers.Integer)  # AES256CBC key
    # add IV
    iv_as_int = int.from_bytes(iv, byteorder='big')
    encoder.write(iv_as_int, asn1.Numbers.Integer)
    encoder.leave()

    encoder.leave()  # RSA key
    encoder.leave()  # key's set

    encoder.enter(asn1.Numbers.Sequence)  # sequence of additional data
    encoder.write(b'\x10\x82', asn1.Numbers.OctetString)  # AES256CBC identifier
    encoder.write(len, asn1.Numbers.Integer)  # ciphertext length
    encoder.leave()
    encoder.leave()

    encoder.write(encrypted)  # encrypted AES256CBC data

    return encoder.output()


# ciphertext from ASN1 file
def cipher_from_asn(filename):
    integers = []
    with open(filename, "rb") as file:
        data = file.read()
        decoder = asn1.Decoder()
        decoder.start(data)
        integers = parse(decoder, integers)
        cipher = data[-integers[-1]:]
    #         n,             e,      cipher_key, cipher_text    IV
    return integers[0], integers[1], integers[2], cipher, integers[3]


# sign to ASN1
def sign_to_asn(n, e, sign):
    encoder = asn1.Encoder()
    encoder.start()

    encoder.enter(asn1.Numbers.Sequence)  # header
    encoder.enter(asn1.Numbers.Set)  # key's set
    encoder.enter(asn1.Numbers.Sequence)  # key and sign

    encoder.write(b'\x00\x40', asn1.Numbers.OctetString)  # RSA-SHA identifier
    encoder.write('RSA SIGN', asn1.Numbers.UTF8String)  # string key identifier

    encoder.enter(asn1.Numbers.Sequence)  # public key
    encoder.write(n, asn1.Numbers.Integer)  # n
    encoder.write(e, asn1.Numbers.Integer)  # e
    encoder.leave()

    encoder.enter(asn1.Numbers.Sequence)  # cryptosystem parameters
    encoder.leave()

    encoder.enter(asn1.Numbers.Sequence)  # messages' sign
    encoder.write(sign, asn1.Numbers.Integer)  # s (sign)
    encoder.leave()
    encoder.leave()
    encoder.leave()

    encoder.enter(asn1.Numbers.Sequence)  # additional data
    encoder.leave()
    encoder.leave()

    return encoder.output()


# sign from ASN1 file
def sign_from_asn(filename):
    integers = []
    with open(filename, "rb") as file:
        data = file.read()
        decoder = asn1.Decoder()
        decoder.start(data)
        integers = parse(decoder, integers)
    return integers[0], integers[2]


# encrypt AES-256 CBC
def encrypt_AES256CBC(plain_text, key):
    iv = get_random_bytes(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct_bytes = cipher.encrypt(pad(plain_text, AES.block_size))
    return ct_bytes, iv


# decrypt AES-256 CBC
def decrypt_AES256CBC(cipher_text, key, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv.to_bytes(16, byteorder='big'))
    pt = unpad(cipher.decrypt(cipher_text), AES.block_size)
    return pt


def encrypt_file(file_name, e, n):
    input_file = open(file_name, 'rb')
    plain_text = input_file.read()

    key = get_random_bytes(32) # random AES key
    cipher_text, iv = encrypt_AES256CBC(plain_text, key)
    key_as_number = int.from_bytes(key, byteorder='big')
    cipher_key = pow(key_as_number, e, n)
    asn1_encoded = cipher_to_asn(n, e, cipher_key, len(cipher_text), cipher_text, iv)
    output_file = open(file_name[:-4] + '.asn1', 'wb')
    output_file.write(asn1_encoded)

    print('\n[!] Encryption succeed!\nFile: ' + file_name[:-4] + '.asn1\n')


def decrypt_file(file_name, d):
    n, e, cipher_key, cipher_text, iv = cipher_from_asn(file_name)

    key_as_number = pow(cipher_key, d, n)
    key = key_as_number.to_bytes(32, byteorder='big')

    plain_text = decrypt_AES256CBC(cipher_text, key, iv)
    output_file = open(file_name[:len(file_name) - 5] + '_decrypted' + '.txt', 'wb')
    output_file.write(plain_text)

    print('\n[!] Decryption succeed!\nFile: ' + file_name[:len(file_name) - 5] + '_decrypted' + '.txt' + '\n')


def sign_file(file_name, e, d, n):
    input_file = open(file_name, 'rb')
    r = int.from_bytes(SHA256(input_file.read()).digest(), byteorder='big')
    s = pow(r, d, n)
    asn1_sign = sign_to_asn(n, e, s)

    output_file = open(file_name[:-4] + '.sign', 'wb')
    output_file.write(asn1_sign)
    print('\n[!] Signing succeed!:\nFile:' + file_name[:-4] + '.sign\n')


def check_sign(file_name_sign, file_name_source, e):
    n, sign_as_number = sign_from_asn(file_name_sign)
    sign_as_number = pow(sign_as_number, e, n)
    try:
        with open(file_name_source, 'rb') as input_file:
            file_data = input_file.read()
            sign_as_number_true = int.from_bytes(SHA256(file_data).digest(), byteorder='big')
    except FileNotFoundError:
        print(f"[-] Source file {file_name_source} not found...")
        return

    print(f"Hash from sign: {sign_as_number}")
    print(f"Source file hash: {sign_as_number_true}")

    if sign_as_number == sign_as_number_true:
        print('[+] Signature matches!\n')
    else:
        print('[-] Signature doesn\'t match!\n')


# for RSA
def generate_rsa_params():
    p = getPrime(2048, randfunc=get_random_bytes)
    q = getPrime(2048, randfunc=get_random_bytes)

    n = p * q
    phi_n = (p - 1) * (q - 1)

    e = randint(1, phi_n - 1)
    while gcd(e, phi_n) != 1:
        e = randint(1, phi_n - 1)

    d = inverse(e, phi_n)
    if d < 0:
        d += n

    return e, d, n, p, q


def main():
    e, d, n, p, q = generate_rsa_params()
    print('\n[!] RSA parameters generated, cryptosystem configured\n')

    flag = 0
    while True:
        print('\n1. Encrypt file\n2. Decrypt file\n3. Sign file\n4. Check file\'s sign\n5. Exit')
        try:
            choose_option = int(input('==> '))
            if choose_option == 1:
                print('Enter filename for encrypt: ')
                try:
                    filename = input()
                    encrypt_file(filename, e, n)
                except Exception as e:
                    print(f'[-] Error occured while encrypting file: {e}')
            elif choose_option == 2:
                print('Enter filename for decrypt: ')
                try:
                    filename = input()
                    decrypt_file(filename, d)
                except Exception as e:
                    print(f'[-] Error occured while decrypting file: {e}')
            elif choose_option == 3:
                print('Enter filename for sign: ')
                try:
                    filename = input()
                    sign_file(filename, e, d, n)
                except Exception as e:
                    print(f'[-] Error occured while signing file: {e}')
            elif choose_option == 4:
                try:
                    print('Enter filename for checking file\'s sign (.sign): ')
                    filename1 = input()
                    print('Enter filename for checking file\'s sign (.txt)')
                    filename2 = input()
                    check_sign(filename1, filename2, e)
                except Exception as e:
                    print(f'[-] Error occured while checking file\'s sign: {e}')
            elif choose_option == 5:
                print('[+] Exiting')
                exit(0)
        except Exception as e:
            print(f'[-] General error occured: {e}')


if __name__ == '__main__':
    main()

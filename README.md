# pyRSA
RSA cryptosystem for encrypting and signing files with representation in ASN1 format.

### How to run

1. Install requirements:

```python
pip install -r requirements.txt
```

2. Run using python:

   ```python
   py RSA.py
   ```

### About

The program encrypts and decrypts files using the RSA algorithm. In encryption mode, the program must accept a message file (of any format), an RSA public key, and a symmetric algorithm key as input; it must return an encrypted file with a header that complies with ASN.1 notation as output.
File encryption must be performed using the AES-256 symmetric algorithm in CBC mode; implementation of the symmetric algorithm is not required. The encryption key for the symmetric algorithm is random or specified in the program. The random encryption key for the AES algorithm (32 bytes) must be represented as a number for encryption by the RSA algorithm, with the byte order being MSB.

The most significant unused digits (bytes) of the number should be considered zero. In decryption mode, the program should accept the encrypted file and the RSA private key as input and return the decrypted message as output.

The program also generates and verifies electronic signatures using the RSA algorithm. When implementing the electronic signature algorithm, it is recommended to use the SHA-256 hash algorithm. Since the hash image calculated using the SHA-256 algorithm may be longer than the RSA modulus, when verifying the signature, the value ℎ(𝑚)(𝑚𝑜𝑑 𝑛) should be compared with the signature 𝑠 of message 𝑚. In signature generation mode, the program must accept the file to be signed and the RSA signature key as input, and return a separate signature file as output. In signature verification mode, the program must accept the message and signature file as input, and return the result “Signature accepted” or “Signature invalid” as output.

### Check

To check the results you can use 'dumpasn1.exe'.

"""Sample app with known bad dependencies (planted: nose, pycrypto)."""
import nose
from Crypto.Cipher import AES

from clean import format_greeting


def run_tests():
    return nose.run(argv=["nosetests"])


def encrypt(data, key):
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)


print(format_greeting("World"))
print(run_tests())
print(encrypt(b"data123456789012", b"key1234567890123"))

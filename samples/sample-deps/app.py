"""Sample app with known bad dependencies (planted: nose, pycrypto)."""  # Uses nose and Crypto from requirements.txt to exercise usage-aware deprecation checks. Analyze this fixture as text only.
import nose
from Crypto.Cipher import AES

from clean import format_greeting


def run_tests():  # app.py calls the nose runner and exposes its result to the planted usage check.
    return nose.run(argv=["nosetests"])

# Return cipher output for the fixture’s byte arguments. The top-level call makes Crypto usage visible to F1.
def encrypt(data, key):
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)


print(format_greeting("World"))
print(run_tests())
print(encrypt(b"data123456789012", b"key1234567890123"))

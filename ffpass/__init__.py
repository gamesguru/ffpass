#!/usr/bin/env python3
# PYTHON_ARGCOMPLETE_OK

# Reverse-engineering by Laurent Clevy (@lclevy)
# from https://github.com/lclevy/firepwd/blob/master/firepwd.py

"""
The MIT License (MIT)
Copyright (c) 2018 Louis Abraham <louis.abraham@yahoo.fr>
Laurent Clevy (@lorenzo2472)
# from https://github.com/lclevy/firepwd/blob/master/firepwd.py
\x1b[34m\033[F\033[F

ffpass can import and export passwords from Firefox Quantum.

\x1b[0m\033[1m\033[F\033[F

example of usage:
    ffpass export --file passwords.csv

    ffpass import --file passwords.csv

\033[0m\033[1;32m\033[F\033[F

If you found this code useful, add a star on <https://github.com/louisabraham/ffpass>!

\033[0m\033[F\033[F
"""


import argparse
import binascii
import csv
import json
import logging
import os.path
import secrets
import sqlite3
import string
import sys
from base64 import b64decode, b64encode
from datetime import datetime
from getpass import getpass
from hashlib import pbkdf2_hmac, sha1, sha256, sha512
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

from Crypto.Cipher import AES, DES3
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type.univ import ObjectIdentifier, OctetString, Sequence

MAGIC1 = b"\xf8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"

# des-ede3-cbc
MAGIC2 = (1, 2, 840, 113_549, 3, 7)

# aes-256-cbc
MAGIC_AES = (2, 16, 840, 1, 101, 3, 4, 1, 42)

# pkcs-12-PBEWithSha1AndTripleDESCBC
OID_PKCS12_3DES = (1, 2, 840, 113_549, 1, 12, 5, 1, 3)

# pkcs5PBES2
OID_PBES2 = (1, 2, 840, 113_549, 1, 5, 13)


class NoDatabase(Exception):
    pass


class WrongPassword(Exception):
    pass


class IncompatibleCryptoError(WrongPassword):
    """Raised when encryption parameters are detected that ffpass cannot handle (e.g. 14-byte IV), suggesting the password might be correct but verification failed."""

    pass


class NoProfile(Exception):
    pass


def censor(data):
    """
    Censors the middle third of a hex string or bytes object.
    """
    if not data:
        return None
    s = data.hex() if isinstance(data, (bytes, bytearray)) else str(data)

    length = len(s)
    if length <= 12:
        return s

    third = length // 3
    two_thirds = (2 * length) // 3
    return f"{s[:third]}...{s[two_thirds:]}"


def clean_iv(iv_bytes):
    if len(iv_bytes) == 14:
        return b"\x04\x0e" + iv_bytes
    elif len(iv_bytes) == 18 and iv_bytes.startswith(b"\x04\x10"):
        return iv_bytes[2:]
    return iv_bytes


def PKCS7pad(b, block_size=8):
    pad_len = (-len(b) - 1) % block_size + 1
    return b + bytes([pad_len] * pad_len)


def PKCS7unpad(b):
    if not b:
        return b
    return b[: -b[-1]]


def decrypt3DES(globalSalt, masterPassword, entrySalt, encryptedData):
    import hmac

    hp = sha1(globalSalt + masterPassword.encode()).digest()
    pes = entrySalt + b"\x00" * (20 - len(entrySalt))
    chp = sha1(hp + entrySalt).digest()
    k1 = hmac.new(chp, pes + entrySalt, sha1).digest()
    tk = hmac.new(chp, pes, sha1).digest()
    k2 = hmac.new(chp, tk + entrySalt, sha1).digest()
    k = k1 + k2
    iv = k[-8:]
    key = k[:24]
    logging.info("key={} iv={}".format(key.hex(), iv.hex()))
    return DES3.new(key, DES3.MODE_CBC, iv).decrypt(encryptedData)


def hash_password(global_salt, pwd, method):
    if method == "sha1":
        return sha1(global_salt + pwd.encode("utf-8")).digest()
    elif method == "sha256":
        return sha256(global_salt + pwd.encode("utf-8")).digest()
    elif method == "plaintext":
        return pwd.encode("utf-8")
    elif method == "sha256_no_salt":
        return sha256(pwd.encode("utf-8")).digest()
    elif method == "sha1_no_salt":
        return sha1(pwd.encode("utf-8")).digest()
    elif method == "concat":
        return global_salt + pwd.encode("utf-8")

    # SHA512 Variants
    elif method == "sha512":
        return sha512(global_salt + pwd.encode("utf-8")).digest()
    elif method == "sha512_no_salt":
        return sha512(pwd.encode("utf-8")).digest()

    raise ValueError(f"Unknown hashing method: {method}")


def decrypt_key_entry(a11, global_salt, master_password, hash_method="sha1"):
    try:
        decoded, _ = der_decode(a11)
        key_oid = decoded[0][0].asTuple()

        if key_oid == OID_PBES2:
            # AES Logic
            algo = decoded[0][1][0]
            pbkdf2_params = algo[1]
            entry_salt = pbkdf2_params[0].asOctets()
            iters = int(pbkdf2_params[1])
            key_len = int(pbkdf2_params[2])

            logging.debug(f"  > Method: PBKDF2-HMAC-SHA256 | Iterations: {iters}")
            logging.debug(
                f"  > Salt: {censor(entry_salt)} (Local) + {censor(global_salt)} (Global)"
            )

            enc_pwd = hash_password(global_salt, master_password, hash_method)
            k = pbkdf2_hmac("sha256", enc_pwd, entry_salt, iters, dklen=key_len)

            iv = clean_iv(decoded[0][1][1][1].asOctets())
            logging.debug(f"  > Cipher: AES-256-CBC | IV: {censor(iv)}")

            cipher = AES.new(k, AES.MODE_CBC, iv)
            return PKCS7unpad(cipher.decrypt(decoded[1].asOctets()))

        elif key_oid == OID_PKCS12_3DES:
            # 3DES Logic
            entry_salt = decoded[0][1][0].asOctets()
            ciphertext = decoded[1].asOctets()

            logging.debug("  > Method: PKCS12-3DES-Derivation")
            logging.debug(
                f"  > Salt: {censor(entry_salt)} (Local) + {censor(global_salt)} (Global)"
            )

            return PKCS7unpad(
                decrypt3DES(global_salt, master_password, entry_salt, ciphertext)
            )

    except Exception as e:
        logging.debug(f"  > Failed: {e}")
        return None


def verify_password(global_salt, item2, pwd):  # noqa: C901
    """
    Raises WrongPassword on failure.
    Returns the successful hashing method ('sha1' or 'sha256').
    """
    try:
        decodedItem2, _ = der_decode(item2)
        try:
            algorithm_oid = decodedItem2[0][0].asTuple()
        except (IndexError, AttributeError):
            raise ValueError("Could not decode password validation data structure.")

        # Try various hashing combinations to guess the correct pre-hashing used by Firefox
        methods_to_try = [
            "sha1",
            "sha256",
            "plaintext",
            "sha512",
            "sha256_no_salt",
            "sha1_no_salt",
            "sha512_no_salt",
        ]
        seen_14_byte_iv = False
        for method in methods_to_try:
            try:
                logging.debug(
                    f"Attempting verification with method: {method}. Input Pwd Len: {len(pwd)}"
                )
                if algorithm_oid == OID_PKCS12_3DES:
                    entrySalt = decodedItem2[0][1][0].asOctets()
                    cipherT = decodedItem2[1].asOctets()
                    clearText = decrypt3DES(global_salt, pwd, entrySalt, cipherT)
                    if clearText == b"password-check\x02\x02":
                        logging.info(f"Verified: Method={method} (3DES)")
                        return method

                elif algorithm_oid == OID_PBES2:
                    algo = decodedItem2[0][1][0]
                    pbkdf2_params = algo[1]
                    entry_salt = pbkdf2_params[0].asOctets()
                    iters = int(pbkdf2_params[1])
                    key_len = int(pbkdf2_params[2])

                    hmac_algo = "sha256"
                    if len(pbkdf2_params) > 3:
                        prf_oid = pbkdf2_params[3][0].asTuple()
                        if prf_oid == (1, 2, 840, 113549, 2, 7):
                            hmac_algo = "sha1"
                        elif prf_oid == (1, 2, 840, 113549, 2, 9):
                            hmac_algo = "sha256"
                        elif prf_oid == (1, 2, 840, 113549, 2, 11):
                            hmac_algo = "sha512"

                    cipher_params = decodedItem2[0][1][1]
                    raw_iv = cipher_params[1].asOctets()

                    iv_candidates = [("standard", raw_iv)]
                    if len(raw_iv) == 14:
                        seen_14_byte_iv = True
                        iv_candidates = [
                            ("clean_iv", b"\x04\x0e" + raw_iv),
                            ("pad_start_null", b"\x00\x00" + raw_iv),
                            ("pad_end_null", raw_iv + b"\x00\x00"),
                        ]

                    cipherT = decodedItem2[1].asOctets()
                    for iv_name, iv in iv_candidates:

                        try:
                            enc_pwd = hash_password(global_salt, pwd, method)
                            k = pbkdf2_hmac(
                                hmac_algo, enc_pwd, entry_salt, iters, dklen=key_len
                            )
                            cipher = AES.new(k, AES.MODE_CBC, iv)
                            clearText = cipher.decrypt(cipherT)

                            if clearText == b"password-check\x02\x02":
                                logging.info(f"Verified: Method={method}, IV={iv_name}")
                                if iv_name == "pad_start_null":
                                    logging.warning(
                                        "NOTICE: Profile uses NULL-PREFIXED IVs."
                                    )
                                return method
                            else:
                                logging.debug(
                                    f"    Mismatch: {method} / {iv_name} -> {clearText.hex()}"
                                )

                        except Exception:
                            continue
                else:
                    raise ValueError(f"Unknown OID: {algorithm_oid}")

            except Exception as outer_e:
                logging.debug(f"Method {method} skipped: {outer_e}")
                continue

        if seen_14_byte_iv:
            raise IncompatibleCryptoError()

        raise WrongPassword()

    except WrongPassword:
        raise
    except Exception as e:
        logging.debug(f"Password check failed: {e}")
        raise WrongPassword()


def get_all_keys(directory, pwd=""):
    db = Path(directory) / "key4.db"
    if not db.exists():
        raise NoDatabase()

    conn = sqlite3.connect(str(db))
    c = conn.cursor()

    # 1. Get Global Salt
    c.execute("SELECT item1, item2 FROM metadata WHERE id = 'password'")
    try:
        global_salt, item2 = next(c)
    except StopIteration:
        raise NoDatabase()

    logging.info(f"[*] Global Salt: {censor(global_salt)}")

    # 2. VERIFY PASSWORD EXPLICITLY
    hash_method = verify_password(global_salt, item2, pwd)
    logging.info("[*] Password Verified Correctly")

    # 3. Find ALL Keys
    c.execute("SELECT a11, a102 FROM nssPrivate")
    rows = c.fetchall()
    logging.info(f"[*] Found {len(rows)} entries in nssPrivate")

    # Check if rows exist BEFORE assuming corruption.
    # If the table is empty, it's just an empty DB, not corruption.
    if not rows:
        raise NoDatabase()

    found_keys = []
    for idx, (a11, a102) in enumerate(rows):
        logging.debug(f"[*] Attempting to decrypt Key #{idx} (ID: {censor(a102)})...")

        key = decrypt_key_entry(a11, global_salt, pwd, hash_method)

        if key:
            logging.info(
                f"[*] Decrypted Key #{idx}: {len(key)} bytes | ID: {a102.hex()}"
            )
            found_keys.append(key)
        else:
            logging.debug(f"[*] Key #{idx}: Failed to decrypt (Corrupt?)")

    if not found_keys:
        # Rows existed, but none decrypted successfully.
        # Since password was verified in step 2, this IS corruption.
        raise Exception(
            "Database corrupted: Password verified, but no valid master keys could be decrypted."
        )

    return found_keys, global_salt


def try_decrypt_login(key, ciphertext, iv):
    # Try AES
    if len(key) in [16, 24, 32]:
        try:
            cipher = AES.new(key, AES.MODE_CBC, iv)
            pt = cipher.decrypt(ciphertext)
            res = PKCS7unpad(pt)
            text = res.decode("utf-8")
            if is_valid_text(text):
                return text, "AES-Standard"
        except Exception:
            pass

    # Try 3DES
    if len(key) == 24:
        try:
            cipher = DES3.new(key, DES3.MODE_CBC, iv[:8])
            pt = cipher.decrypt(ciphertext)
            res = PKCS7unpad(pt)
            text = res.decode("utf-8")
            if is_valid_text(text):
                return text, "3DES-Standard"
        except Exception:
            pass

    return None, None


def is_valid_text(text):
    if not text or len(text) < 2:
        return False
    printable = set(string.printable)
    if sum(1 for c in text if c in printable) / len(text) < 0.9:
        return False
    return True


def decodeLoginData(key, data):
    try:
        asn1data, _ = der_decode(b64decode(data))
        iv = clean_iv(asn1data[1][1].asOctets())
        ciphertext = asn1data[2].asOctets()

        text, method = try_decrypt_login(key, ciphertext, iv)
        if text:
            return text
        raise ValueError("Decryption failed")
    except Exception:
        raise ValueError("Decryption failed")


def encodeLoginData(key, data):
    asn1data = Sequence()
    asn1data[0] = OctetString(MAGIC1)
    asn1data[1] = Sequence()

    if len(key) == 32:  # AES-256
        iv = secrets.token_bytes(16)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        ciphertext = cipher.encrypt(PKCS7pad(data.encode(), block_size=16))

        asn1data[1][0] = ObjectIdentifier(MAGIC_AES)
        asn1data[1][1] = OctetString(iv)
        asn1data[2] = OctetString(ciphertext)

    elif len(key) == 24:  # 3DES
        iv = secrets.token_bytes(8)
        des = DES3.new(key, DES3.MODE_CBC, iv)
        ciphertext = des.encrypt(PKCS7pad(data.encode(), block_size=8))

        asn1data[1][0] = ObjectIdentifier(MAGIC2)
        asn1data[1][1] = OctetString(iv)
        asn1data[2] = OctetString(ciphertext)
    else:
        raise ValueError(f"Unknown key type/size: {len(key)}")

    return b64encode(der_encode(asn1data)).decode()


def getJsonLogins(directory):
    with open(directory / "logins.json", "r") as loginf:
        jsonLogins = json.load(loginf)
    return jsonLogins


def dumpJsonLogins(directory, jsonLogins):
    with open(directory / "logins.json", "w") as loginf:
        json.dump(jsonLogins, loginf, separators=(",", ":"))


def exportLogins(key, jsonLogins):
    if "logins" not in jsonLogins:
        logging.error("no 'logins' key in logins.json")
        return []
    logins = []
    for row in jsonLogins["logins"]:
        if row.get("deleted"):
            continue
        try:
            user = decodeLoginData(key, row["encryptedUsername"])
            pw = decodeLoginData(key, row["encryptedPassword"])
            logins.append((row["hostname"], user, pw))
        except Exception as e:
            if logging.getLogger().isEnabledFor(logging.DEBUG):
                logging.debug(f"Failed to decrypt {row.get('hostname')}: {e}")
            continue
    return logins


def readCSV(csv_file):

    reader = csv.reader(csv_file)

    logins = []
    first_row = None

    # Loop through logins
    for i, row in enumerate(reader):

        logging.debug(f"row: {row}")

        # Peek at the first line to detect if it is a header or normal row
        if first_row is None:
            logging.debug(f"first_row: {row}")
            first_row = row

            # Break if we get an empty first row
            if (not row) or (len(row) != 3) or (not row[1] and not row[2]):
                logging.debug(f"Breaking loop since we got an empty row at index={i}.")
                break
            # Heuristic: if it lacks a URL (index=1) and has user,pass (index=2,3), assume it's a header and continue
            if first_row[0].lower() in {
                "url",
                "hostname",
                "website",
                "site",
                "address",
                "link",
            } or (
                first_row[1].lower() in {"username", "uname", "user", "u"}
                and first_row[2].lower() in {"password", "passwd", "pass", "p"}
            ):
                logging.debug(
                    f"Continuing (skipping) over first row: index=0, [is_header={True}]."
                )
                continue

            # ~~~ END peek at first row ~~~~~~~~~~

        # Break if we get an empty row at any time
        if (not row) or (len(row) != 3) or (not row[1] and not row[2]):
            logging.debug(f"Breaking loop since we got an empty row at index={i}.")
            break

        u, n, p = row
        logins.append((rawURL(u), n, p))

    return logins


def rawURL(url):
    if not url:
        return ""

    # Fix for schemeless URLs (e.g. "test.com" -> "https://test.com")
    # Without a scheme, urlparse puts the whole string in 'path' and leaves 'netloc' empty.
    # ffpass expects 'netloc' to be populated to strip paths.
    if "://" not in url:
        url = "https://" + url

    p = urlparse(url)
    return type(p)(*p[:2], *[""] * 4).geturl()


def addNewLogins(key, jsonLogins, logins):
    nextId = jsonLogins["nextId"]
    timestamp = int(datetime.now().timestamp() * 1000)
    logging.warning(f"adding {len(logins)} logins")
    for i, (url, username, password) in enumerate(logins, nextId):
        logging.info(f"adding {url} {username}")
        entry = {
            "id": i,
            "hostname": url,
            "httpRealm": None,
            "formSubmitURL": "",
            "usernameField": "",
            "passwordField": "",
            "encryptedUsername": encodeLoginData(key, username),
            "encryptedPassword": encodeLoginData(key, password),
            "guid": "{%s}" % uuid4(),
            "encType": 1,
            "timeCreated": timestamp,
            "timeLastUsed": timestamp,
            "timePasswordChanged": timestamp,
            "timesUsed": 0,
        }
        jsonLogins["logins"].append(entry)
    jsonLogins["nextId"] += len(logins)


# Constants used to guess cross-platform
PROFILE_GUESS_DIRS = {
    "darwin": "~/Library/Application Support/Firefox/Profiles",
    "linux": "~/.mozilla/firefox",
    "win32": os.path.expandvars("%APPDATA%\\Mozilla\\Firefox\\Profiles"),
    "cygwin": os.path.expandvars("%APPDATA%\\Mozilla\\Firefox\\Profiles"),
}


def getProfiles() -> list[Path]:
    paths = Path(PROFILE_GUESS_DIRS[sys.platform]).expanduser()
    logging.debug(f"Paths: {paths}")
    profiles = [path.parent for path in paths.glob(os.path.join("*", "logins.json"))]
    logging.debug(f"Profiles: {profiles}")
    return profiles


def get_native_logins(directory, password):
    """
    Attempts to decrypt logins using safe, native NSS interactions via ctypes.
    Returns list of logins or None/Empty list on failure.
    """
    try:
        # Import explicitly to handle potential path issues
        try:
            from ffpass.nss import decrypt_logins_native
        except ImportError:
            try:
                from nss import decrypt_logins_native
            except ImportError:
                import sys

                root_dir = str(Path(__file__).resolve().parent.parent)
                if root_dir not in sys.path:
                    sys.path.append(root_dir)
                from ffpass.nss import decrypt_logins_native

        return decrypt_logins_native(directory, password)
    except Exception as e:
        logging.debug(f"Native decryption attempt failed: {e}")
        return None


def guessDir() -> Path:
    if sys.platform not in PROFILE_GUESS_DIRS:
        logging.error(
            f"Automatic profile selection is not supported for {sys.platform}"
        )
        logging.error("Please specify a profile to parse (-d path/to/profile)")
        raise NoProfile

    profiles = getProfiles()

    if len(profiles) == 0:
        logging.error("Cannot find any Firefox profiles")
        raise NoProfile

    if len(profiles) > 1:
        logging.error(
            "More than one profile detected. Please specify a profile to parse (-d path/to/profile)"
        )
        logging.error("valid profiles:\n\t\t" + "\n\t\t".join(map(str, profiles)))
        raise NoProfile

    profile_path = profiles[0]

    logging.info(f"Using profile: {profile_path}")
    return profile_path


def askpass(directory, allow_native=False):
    # Determine initial password source
    password = os.environ.get("FFPASS_SECRET", "")
    is_interactive = sys.stdin.isatty() and not password

    # If interactive and no env secret, prompt immediately for the first attempt
    if is_interactive:
        password = getpass("Master Password: ")

    n = 0
    # Max attempts: If env var set, try it once. If fails and non-interactive, stop.
    # If interactive, allow retry.
    # User requested trying "twice".
    n_max = 2

    while True:
        # 1. Try Python Protocol
        try:
            keys, _ = get_all_keys(directory, password)
            # Prefer 32-byte key, fallback to first
            best_key = next((k for k in keys if len(k) == 32), keys[0])
            logging.info(
                f"Selected Master Key: {len(best_key)} bytes (from {len(keys)} candidates)"
            )
            return best_key, None
        except (WrongPassword, IncompatibleCryptoError):
            # Python protocol failed.
            pass  # Fall through to native check

        # 2. Try Native Protocol (Fallback)
        if allow_native:
            # We treat native failure as silent (wrong password) unless it succeeds.
            # But we might want to log if it was attempted.
            native_res = get_native_logins(directory, password)
            if native_res:
                logging.info("Successfully authenticated via Native NSS backend.")
                return None, native_res

        # 3. Handle Failure / Retry Loop
        n += 1

        # If we are non-interactive/env-var based, do NOT loop unless we are falling back to interactive?
        # If FFPASS_SECRET was used (n=1 checked), and verification failed...
        if os.environ.get("FFPASS_SECRET"):
            logging.error("FFPASS_SECRET verification failed (both Python and Native).")
            break

        if n >= n_max:
            logging.error(f"Wrong master password after {n} prompts.")
            break

        print("Wrong password. Please try again.")
        password = getpass("Master Password: ")

    return None, None


def main_inspect(args):  # noqa: C901
    db_path = args.directory / "key4.db"
    if not db_path.exists():
        logging.error(f"Error: {db_path} not found.")
        return

    print(f"Inspecting Profile: {args.directory}")
    print(f"Database: {db_path}")

    conn = sqlite3.connect(str(db_path))
    c = conn.cursor()

    print("\n[METADATA]")
    c.execute("SELECT id, item1, item2 FROM metadata WHERE id = 'password'")
    row = c.fetchone()
    if row:
        print(f"  ID: {row[0]}")
        if args.reveal_keys:
            print(f"  Global Salt: {binascii.hexlify(row[1]).decode()}")
        else:
            gs_hex = binascii.hexlify(row[1]).decode()
            print(f"  Global Salt: {censor(gs_hex)} (Use --reveal-keys to show full)")
        print(f"  Password Check Data ({len(row[2])} bytes)")

        try:
            decoded, _ = der_decode(row[2])
            # Structure is typically:
            # Sequence:
            #   Sequence (AlgorithmIdentifier for KDF): e.g. pkcs5PBES2
            #     OID
            #     Sequence (PBES2-params):
            #       Sequence (KeyDerivationFunc):
            #         OID (pkcs5PBKDF2)
            #         Sequence (PBKDF2-params): [salt, iters, keylen, prf]
            #       Sequence (EncryptionScheme):
            #         OID (aes256-cbc)
            #         OctetString (IV)
            #   OctetString (Ciphertext)

            pbes2_params = decoded[0][1]
            kdf_seq = pbes2_params[0]
            kdf_oid = kdf_seq[0]
            pbkdf2_params = kdf_seq[1]

            print(f"  KDF OID: {kdf_oid} (Expected: {OID_PBES2} for PBES2)")

            salt = pbkdf2_params[0]
            iters = pbkdf2_params[1]
            key_length = pbkdf2_params[2]

            if args.reveal_keys:
                print(f"    Salt: {binascii.hexlify(salt.asOctets()).decode()}")
            else:
                s_hex = binascii.hexlify(salt.asOctets()).decode()
                print(f"    Salt: {censor(s_hex)} (Use --reveal-keys to show full)")
            print(f"    Iterations: {iters}")
            print(f"    Key Length: {key_length}")

            hmac_algo = "Unknown (Default/SHA1)"
            if len(pbkdf2_params) > 3:
                prf_oid = pbkdf2_params[3][0].asTuple()
                if prf_oid == (1, 2, 840, 113549, 2, 7):
                    hmac_algo = "HMAC-SHA1"
                elif prf_oid == (1, 2, 840, 113549, 2, 9):
                    hmac_algo = "HMAC-SHA256"
                elif prf_oid == (1, 2, 840, 113549, 2, 11):
                    hmac_algo = "HMAC-SHA512"
                else:
                    hmac_algo = f"OID {prf_oid}"
            print(f"    PRF: {hmac_algo}")

            # Encryption Scheme
            enc_scheme = pbes2_params[1]
            enc_oid = enc_scheme[0]
            iv = enc_scheme[1].asOctets()

            print("  Encryption Scheme:")
            print(f"    OID: {enc_oid}")
            if args.reveal_keys:
                print(f"    IV: {binascii.hexlify(iv).decode()} (Length: {len(iv)})")
            else:
                iv_hex = binascii.hexlify(iv).decode()
                print(f"    IV: {censor(iv_hex)} (Length: {len(iv)})")

            if len(iv) == 14:
                print("\n  [!] WARNING: Non-standard 14-byte IV detected.")
                print("  [!] This profile REQUIRES Native NSS backend for decryption.")
            elif len(iv) == 16:
                print("  [OK] Standard 16-byte IV.")

        except Exception as e:

            print(f"  [ERROR] ASN.1 Decode Failed: {e}")
            logging.debug(e, exc_info=True)
    else:
        print("  No 'password' entry found via SELECT.")

    print("\n[KEYS]")
    c.execute("SELECT count(*) FROM nssPrivate")
    count = c.fetchone()[0]
    print(f"  nssPrivate Entries: {count}")

    conn.close()


def main_export(args):
    # args.directory is passed. allow_native=True for export.
    key, native_logins = askpass(args.directory, allow_native=True)

    if native_logins:
        # Native backend succeeded where python failed (or was chosen)
        # Convert to list of tuples for CSV writer
        logins = []
        for login in native_logins:
            logins.append((login["hostname"], login["username"], login["password"]))

    elif key:
        # Python backend succeeded
        jsonLogins = getJsonLogins(args.directory)
        logins = exportLogins(key, jsonLogins)

    else:
        # Both failed or user cancelled
        logging.error("Failed to derive master key.")
        return

    # Hard-code to "\n" to fix Windows bug with every other row empty: [a, "", b, "", ...].
    writer = csv.writer(args.file, lineterminator="\n")
    writer.writerow(["url", "username", "password"])
    writer.writerows(logins)


def main_import(args):
    # askpass handles stdin/tty detection for the password prompt automatically
    # Native backend is read-only (export), so allow_native=False
    key, _ = askpass(args.directory, allow_native=False)

    if not key:
        logging.error("Failed to derive master key.")
        return

    jsonLogins = getJsonLogins(args.directory)
    logins = readCSV(args.file)
    addNewLogins(key, jsonLogins, logins)
    dumpJsonLogins(args.directory, jsonLogins)


def makeParser():
    parser = argparse.ArgumentParser(
        prog="ffpass",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="mode")
    subparsers.required = True

    parser_export = subparsers.add_parser(
        "export", description="outputs a CSV with header `url,username,password`"
    )
    parser_import = subparsers.add_parser(
        "import",
        description="imports a CSV with columns `url,username,password` (order insensitive)",
    )
    parser_inspect = subparsers.add_parser(
        "inspect", description="inspect key4.db metadata structures"
    )
    parser_inspect.add_argument(
        "--reveal-keys",
        action="store_true",
        help="Show sensitive keys/salts/IVs in output",
    )

    parser_import.add_argument(
        "-f",
        "--file",
        dest="file",
        type=argparse.FileType("r", encoding="utf-8"),
        default=sys.stdin,
    )
    parser_export.add_argument(
        "-f",
        "--file",
        dest="file",
        type=argparse.FileType("w", encoding="utf-8"),
        default=sys.stdout,
    )

    for sub in subparsers.choices.values():
        arg = sub.add_argument(
            "-p",  # matches native: firefox -p
            "-d",
            "--directory",
            "--dir",
            type=Path,
            metavar="DIRECTORY",
            default=None,
            help="Firefox profile directory",
        )
        # Use argcomplete completer instead of 'choices='
        # This allows arbitrary paths (tests) but gives users tab completion.
        arg.completer = lambda **kwargs: [str(p) for p in getProfiles()]

        sub.add_argument("-v", "--verbose", action="store_true")
        sub.add_argument("--debug", action="store_true")

    parser_inspect.set_defaults(func=main_inspect)

    parser_import.set_defaults(func=main_import)
    parser_export.set_defaults(func=main_export)

    # Try to load argcomplete
    try:
        import argcomplete

        argcomplete.autocomplete(parser)

    except (ImportError, ModuleNotFoundError):
        sys.stderr.write(
            "Error: argcomplete not found, run 'pip install argcomplete' "
            "and add the hook to your shell RC for tab completion."
        )
        sys.stderr.write(os.linesep)
        sys.stderr.flush()

    return parser


def main():
    parser = makeParser()
    args = parser.parse_args()

    # Determine log level
    log_level = logging.WARNING
    if args.debug:
        log_level = logging.DEBUG
    elif args.verbose:
        log_level = logging.INFO

    logging.basicConfig(level=log_level, format="%(message)s")

    # Try to obtain profile directory
    if args.directory is None:
        try:
            args.directory = guessDir().expanduser()
        except NoProfile:
            logging.error("No Firefox profile selected.")
            parser.print_help()
            parser.exit()

    # Run arg parser
    try:
        # Wrap in try/except for BrokenPipeError to allow piping to head, i.e., ffpass export | head -5
        try:
            args.func(args)
        except BrokenPipeError:
            sys.stdout = os.fdopen(1, "w")

    except NoDatabase:
        logging.error("Firefox password database is empty.")


if __name__ == "__main__":
    main()

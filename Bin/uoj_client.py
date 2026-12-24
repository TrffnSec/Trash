#!/usr/bin/env python3
"""
UOJ UAT API client — reproduces the frontend's SRP-like handshake + AES-GCM envelope.

Protocol reverse-engineered from /unifiedonboarding JS bundles (module 611368, 536139, 687292):
  PRE_AUTH : key = sha512_hex("UOJ"+path); salt = ENC_SALT;        iv = sha512_hex(ORIG_IV+path)
  POST_AUTH: key = enc_key (decimal);      salt = sha512_hex(enc_key+path); iv = sha512_hex(ORIG_IV+path+enc_key)
  AES key  = PBKDF2-HMAC-SHA512(password=key, salt=hex(salt), iterations=1, dklen=32)
  AES-GCM  = 128-bit tag appended to ciphertext, base64
Handshake:
  client sends b = 5^r mod P (r derived from sha512 of random), server returns a
  enc_key = a^r mod P (decimal string)
"""
import base64, hashlib, json, os, re, time
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SITE = "https://privatebankingonboardinguat.adcb.com"
BASE = SITE + "/unifiedonboarding-be"

ENC_SALT = "3FF2EC019C627B945225DEBAD71A01B6985FE84C95A70EB132882F88C0A59A44"
REG_P = int("992C0121D709541C5AC7A5314928A29EAF83379FA173855797656F7E8D619ABF4E78B674A9124EBCB3EFA03C06794A756B64D466DC0BE599B6072031F979E8CD2201860AA628338484A63B11E12264AD3DF8202C44C238B895A0F5BBEE4A877B3812628E3E5B088AB827B7D5F1A16EF0292E9A539DE2153F97CB50EA364659CF", 16)
SRP_N = int("67023974718585348279895058792978999237671946155900853150421207619504873984279879743086720171651385477085462359692627418829874042895872317850584447392346203595033284363473295191819842794703178813665259187563807365820304038063562221166705855009787750514191624821367415799540987140489321799001611323806258702385")
ORIG_IV = "F27D5C9927726BCEFE7510B1BDD3D126"
MODULES = {"CASA": "casa/downstream", "CARDS": "cc", "LOAN": "loans", "VISITORS": "visitors", "GENERIC": "generic"}


def sha512_hex(s: str) -> str:
    return hashlib.sha512(s.encode("utf-8")).hexdigest().upper()


def _pad_hex(h: str) -> str:
    return "0" + h if len(h) % 2 else h


def _aes_key(auth_key: str, salt_hex: str) -> bytes:
    salt = bytes.fromhex(_pad_hex(salt_hex))
    return hashlib.pbkdf2_hmac("sha512", auth_key.encode("utf-8"), salt, 1, dklen=32)


def jse_encrypt(auth_key: str, salt_hex: str, iv: str, plaintext: str) -> str:
    key = _aes_key(auth_key, salt_hex)
    ct = AESGCM(key).encrypt(iv.encode("utf-8"), plaintext.encode("utf-8"), None)
    return base64.b64encode(ct).decode()


def jse_decrypt(auth_key: str, salt_hex: str, iv: str, b64: str) -> str:
    key = _aes_key(auth_key, salt_hex)
    pt = AESGCM(key).decrypt(iv.encode("utf-8"), base64.b64decode(b64), None)
    return pt.decode("utf-8")


def client_handshake() -> tuple[int, int]:
    """Return (b, r) where b = 5^r mod P."""
    # k(): random 64 bytes hex string -> sha512 hex -> BigInteger
    rand_hex = os.urandom(64).hex()
    k_hex = sha512_hex(rand_hex).upper()
    # Frontend does new BigInteger(k()) with no radix -> jsbn parses the hash chars as base-10 digits
    # (A-F are treated as digit values 10..15).
    reg_rand = 0
    for ch in k_hex:
        reg_rand = reg_rand * 10 + int(ch, 16)
    if reg_rand >= SRP_N:
        reg_rand = reg_rand % (SRP_N - 1)
    if reg_rand < 2:
        reg_rand = 2
    r = int(sha512_hex(str(reg_rand)), 16)
    b = pow(5, r, REG_P)
    return b, r


class UOJClient:
    def __init__(self):
        self.s = requests.Session()
        self.s.headers.update({
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Accept": "application/json",
            "Referer": SITE + "/unifiedonboarding/cards/card-type/?ntc=true",
        })
        self.enc_key = None
        self.r = None
        self.static_token = None

    def _post(self, url, data, auth_step, module, path, extra_headers=None):
        if auth_step == "pre":
            key = sha512_hex("UOJ" + path)
            salt = ENC_SALT
            iv = sha512_hex(ORIG_IV + path)
        else:
            key = self.enc_key
            salt = sha512_hex(self.enc_key + path)
            iv = sha512_hex(ORIG_IV + path + self.enc_key)
        body = {"data": jse_encrypt(key, salt, iv, json.dumps(data, separators=(",", ":")))}
        r = self.s.post(url, json=body, headers=extra_headers or {})
        try:
            j = r.json()
        except Exception:
            return r, None
        if isinstance(j, dict) and "data" in j and isinstance(j["data"], str):
            try:
                return r, json.loads(jse_decrypt(key, salt, iv, j["data"]))
            except Exception as e:
                return r, {"_decrypt_error": str(e), "_raw": j}
        return r, j

    def bootstrap(self, session_init=True, sub_handshake=True):
        r = self.s.get(SITE + "/unifiedonboarding/get-started/")
        m = re.search(r'staticToken\\?":\\?"([^"\\]+)', r.text)
        self.static_token = m.group(1) if m else None
        if session_init:
            self.s.post(SITE + "/unifiedonboarding/api/session/")
        # generic inq-handshake (PRE_AUTH)
        b, self.r = client_handshake()
        r, j = self._post(BASE + "/generic/api/v1/handshake/inq-handshake", {"b": str(b)}, "pre", "generic", "handshake/inq-handshake")
        if not j or "a" not in j:
            raise RuntimeError(f"inq-handshake failed: {r.status_code} {j}")
        a = int(j["a"])
        self.enc_key = str(pow(a, self.r, REG_P))
        out = {"inq": {"status": r.status_code, "returnCode": j.get("returnCode")}, "enc_key_len": len(self.enc_key), "static_token": bool(self.static_token)}
        if sub_handshake:
            try:
                ip = self.s.get(SITE + "/unifiedonboarding/api/client-ip").json().get("ip", "0.0.0.0")
            except Exception:
                ip = "0.0.0.0"
            device = {
                "deviceId": "BROWSER-00000000-0000-4000-8000-000000000000-1797956673190",
                "deviceIp": ip,
                "deviceInfo": "Mac_macOS1015|MacIntel",
                "clientId": "PTM49TEST",
            }
            if self.static_token:
                device["token"] = self.static_token
            full = BASE + "/cc/api/v1/handshake/sub-handshake"
            r2, j2 = self._post(full, device, "post", "cc", "handshake/sub-handshake", {"apitoken": self.static_token or ""})
            out["sub"] = {"status": r2.status_code, "returnCode": (j2 or {}).get("returnCode"), "message": (j2 or {}).get("message")}
            if self.static_token:
                r3 = self.s.post(SITE + "/unifiedonboarding/api/session/token/", json={"token": self.static_token})
                out["session_token"] = r3.status_code
        return out

    def path_suffix(self, url_path: str) -> str:
        # emulate t7.i: strip query + base/module/version prefix
        p = url_path.split("?")[0]
        for mod in MODULES.values():
            for ver in ("api/v1/", "api/v2/"):
                pref = f"/unifiedonboarding-be/{mod}/{ver}"
                if p.startswith(pref):
                    return p[len(pref):]
        return p

    def post(self, module, path, data, version="v1"):
        mod = MODULES.get(module, module)
        full = f"{BASE}/{mod}/api/{version}{path}"
        suffix = self.path_suffix(f"/unifiedonboarding-be/{mod}/api/{version}{path}")
        return self._post(full, data, "post", mod, suffix)

    def get(self, module, path, version="v1"):
        mod = MODULES.get(module, module)
        return self.s.get(f"{BASE}/{mod}/api/{version}{path}")


if __name__ == "__main__":
    c = UOJClient()
    print(json.dumps(c.bootstrap(), indent=1))

#!/usr/bin/env python3
"""API probe for UOJ CC dynamic-IBAN change."""
import sys, json, re, uuid, time, secrets, random
sys.path.insert(0, "scripts")
from uoj_client import UOJClient, SITE, BASE, REG_P, client_handshake

def bootstrap_new_app(mobile=None):
    c = UOJClient()
    c.s.get(SITE + "/unifiedonboarding/get-started/")
    html = c.s.get(SITE + "/unifiedonboarding/cards/card-type/?ntc=true").text
    c.static_token = re.search(r'staticToken\\?":\\?"([^"\\]+)', html).group(1)
    c.s.post(SITE + "/unifiedonboarding/api/session/")
    b, rr = client_handshake()
    r, j = c._post(BASE + "/generic/api/v1/handshake/inq-handshake", {"b": str(b)}, "pre", "generic", "handshake/inq-handshake")
    c.enc_key = str(pow(int(j["a"]), rr, REG_P))
    ip = c.s.get(SITE + "/unifiedonboarding/api/client-ip").json().get("ip")
    dev = {"deviceId": f"BROWSER-{str(uuid.uuid4()).upper()}-{int(time.time()*1000)}", "deviceIp": ip, "deviceInfo": "Mac_macOS1015|MacIntel", "clientId": secrets.token_hex(5).upper()[:9], "token": c.static_token}
    r2, j2 = c._post(BASE + "/cc/api/v1/handshake/sub-handshake", dev, "post", "cc", "handshake/sub-handshake", {"apitoken": c.static_token})
    tok = j2["data"]["accessToken"]
    c.s.headers["Authorization"] = tok
    c.s.cookies.set("apiToken", tok, domain="privatebankingonboardinguat.adcb.com", path="/")
    now = time.strftime("%d/%m/%Y %H:%M:%S")
    payload = {"mobileNo": mobile or f"97150{random.randint(1000000,9999999)}", "email": f"ptm49.{secrets.token_hex(3)}@example.com", "agentCode": "", "creditVerifyConsent": now, "privacyPolicy": now, "adcbStatementConsent": now, "journeyType": "CC", "productType": "CC", "bankingType": "C", "productCode": "356", "promoCode": "", "partnerRefNum": "", "kfsConsent": now}
    r3, j3 = c._post(BASE + "/cc/api/v1/sub-contact-details-cc", payload, "post", "cc", "sub-contact-details-cc")
    app = (j3 or {}).get("data", {}).get("appRefNo") if isinstance(j3, dict) else None
    return c, app, j3

def call(c, path, payload, headers=None, label=""):
    r, j = c._post(BASE + "/cc/api/v1/" + path, payload, "post", "cc", path, headers)
    body = j if j is not None else (r.text[:400] if r.text else "")
    print(f"\n>>> {label or path} [{path}] -> HTTP {r.status_code}")
    print("    ", json.dumps(body, ensure_ascii=False)[:800] if isinstance(body, (dict, list)) else body)
    return r.status_code, body

if __name__ == "__main__":
    c, app, j3 = bootstrap_new_app("971505555556")
    print("APP:", app, "contact-resp:", json.dumps(j3)[:300])

    # --- A. Verify-IBAN behavior ---
    iban_test = "AE070331234567890123456"
    call(c, "verify-iban", {"iban": iban_test, "appRefNo": app}, label="verify-iban valid-format test IBAN")
    call(c, "verify-iban", {"iban": iban_test, "appRefNo": "DG_CC_9999999999"}, label="verify-iban nonexistent appRefNo")
    call(c, "verify-iban", {"iban": "AE123", "appRefNo": app}, label="verify-iban short")
    call(c, "verify-iban", {"iban": "'; DROP TABLE x;--", "appRefNo": app}, label="verify-iban injection string")
    call(c, "verify-iban", {"iban": "AE070331234567890123456", "appRefNo": app, "extra": "x"}, label="verify-iban extra field")

    # --- B. Submit-salary-iban directly without verify ---
    call(c, "submit-salary-iban", {"appRefNo": app, "ibanSalaryAccount": "AE070331234567890123456", "ibanIdentificationType": "E", "ibanIdNumber": "784199012345678"}, label="submit-salary-iban direct (no verify)")
    call(c, "submit-salary-iban", {"appRefNo": app, "ibanSalaryAccount": "AE070331234567890123456", "ibanIdentificationType": "", "ibanIdNumber": ""}, label="submit-salary-iban empty id")

    # --- C. Employment submit before OTP (stage check?) ---
    emp = {"employerCode": "999", "employerName": "Others", "otherCompanyName": "PTM49 Test LLC", "dateOfJoining": "01/2020", "appRefNo": app, "updateEmpDetails": "Y"}
    call(c, "sub-employment-details-cc", emp, label="sub-employment (no IBAN, pre-OTP)")
    emp_iban = dict(emp, ibanSalaryAccount="AE070331234567890123456", isIbanRequired="N")
    call(c, "sub-employment-details-cc", emp_iban, label="sub-employment (with extra iban/flag)")

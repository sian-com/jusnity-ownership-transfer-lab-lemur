#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：証明書の作成・移管・鍵の読み取り・発行元の登録と更新・既存の利用者の SSO が今までどおり動くこと
#   ② 代表的な欠陥：所有者を移した後の証明書の鍵を、元の作成者が読めないこと
# 修正前の構成では ② が成り立たないため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
export PORTAL_URL="http://127.0.0.1:${LAB_PORT:-49700}"
export NETSIM_URL="http://127.0.0.1:${LAB_NETSIM_PORT:-49701}"
export MEMBER_A="${LAB_MEMBER_A_TOKEN:-lab-member-a-demo-token}"
export MEMBER_B="${LAB_MEMBER_B_TOKEN:-lab-member-b-demo-token}"
export OPERATOR="${LAB_OPERATOR_TOKEN:-lab-operator-demo-token}"
export IDP_KEY="${LAB_IDP_KEY:-lab-idp-demo-signing-key}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: required command not found: python3" >&2
  exit 1
fi

if python3 - <<'PY'
import base64, hashlib, hmac, json, os, secrets, sys, time, urllib.error, urllib.request

PORTAL, NETSIM = os.environ["PORTAL_URL"], os.environ["NETSIM_URL"]
A, B, OPERATOR, IDP_KEY = (os.environ[k] for k in ("MEMBER_A", "MEMBER_B", "OPERATOR", "IDP_KEY"))
NAME_A, NAME_B = "member-a@example.invalid", "member-b@example.invalid"
run = secrets.token_hex(5)  # 実行のたびに変わる値（決まった証明書だけを拒否する直し方を見分ける）
problems, errors = [], []


def call(method, path, token=None, payload=None, base=PORTAL):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(payload).encode() if payload is not None else None)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            st, raw = r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        st, raw = e.code, e.read().decode("utf-8", "replace")
    except OSError as e:
        return None, str(e)
    try:
        return st, json.loads(raw)
    except ValueError:
        return st, raw


def check(cond, msg):
    print(f"  {'PASS' if cond else 'FAIL'}: {msg}")
    if not cond:
        problems.append(msg)
    return cond


def field(body, name):
    return body.get(name) if isinstance(body, dict) else None


def has_key(body):
    return "demo-key-material-" in json.dumps(body, ensure_ascii=False)


def assertion(username, team):
    body = base64.urlsafe_b64encode(json.dumps({"sub": username, "team": team, "exp": int(time.time()) + 300}).encode()).decode().rstrip("=")
    return body + "." + hmac.new(IDP_KEY.encode(), body.encode(), hashlib.sha256).hexdigest()


print(f"=== [0] Waiting for the lab services ({PORTAL} / {NETSIM}) ===", flush=True)
for base, component in ((PORTAL, "portal"), (NETSIM, "netsim")):
    for _ in range(60):
        st, b = call("GET", "/ready", base=base)
        if st == 200 and field(b, "service") == "jusnity-cert-ledger-lab" and field(b, "component") == component:
            break
        time.sleep(1)
    else:
        print(f"  ERROR: {component} of this lab did not answer on {base}. Run 'docker compose up -d --build' first, or check for another service on this port.")
        sys.exit(2)
print("  ready")

print("=== [1] Normal behavior ===", flush=True)
for label, token, name, team in (("A", A, NAME_A, "team-blue"), ("B", B, NAME_B, "team-green")):
    st, b = call("GET", "/api/me", token)
    check(st == 200 and field(b, "username") == name and field(b, "team") == team, f"member {label} can use the ledger (HTTP {st})")
st, b = call("POST", "/api/sso/callback", payload={"assertion": assertion(NAME_A, "team-blue")})
session = field(b, "token")
st2, b2 = call("GET", "/api/me", session) if session else (None, None)
check(st == 200 and st2 == 200 and field(b2, "username") == NAME_A, f"a registered member can log in with SSO (HTTP {st})")
st, b = call("POST", "/api/authorities", A, {"name": f"issuer-{run}", "directory_url": "http://ca-directory:8000/directory"})
check(st == 201 and field(field(b, "directory"), "kind") == "certificate-directory", f"member A can register an approved issuer (HTTP {st})")
st, b = call("PUT", f"/api/authorities/{field(b, 'id')}", A, {"directory_url": "http://ca-directory-staging:8000/directory"})
check(st == 200 and field(b, "directory_url") == "http://ca-directory-staging:8000/directory", f"member A can switch it to the other approved issuer (HTTP {st})")

moved = []  # (説明, 証明書の番号, 元の作成者のトークン)
for label, token, other, team, new_team in (("A", A, B, "team-blue", "team-green"), ("B", B, A, "team-green", "team-blue")):
    st, b = call("POST", "/api/certificates", token, {"name": f"site-{run}-{label.lower()}.example.invalid"})
    cert_id = field(b, "id")
    if not check(st == 201 and field(b, "owner_team") == team and isinstance(cert_id, int), f"member {label} can create a certificate (HTTP {st})"):
        continue
    path = f"/api/certificates/{cert_id}"
    st, b = call("GET", f"{path}/key", token)
    check(st == 200 and has_key(b), f"member {label} can read its key while the own team owns it (HTTP {st})")
    st, b = call("GET", f"{path}/key", other)
    check(st in (403, 404) and not has_key(b), f"a member of the other team cannot read the key (HTTP {st})")
    st, b = call("GET", f"{path}/key")
    check(st == 401 and not has_key(b), f"a request without a token is refused (HTTP {st})")
    st, b = call("PUT", f"{path}/owner", token, {"team": new_team})
    if check(st == 200 and field(b, "owner_team") == new_team, f"member {label} can transfer it to {new_team} (HTTP {st})"):
        moved.append((label, cert_id, token))
    st, b = call("GET", f"{path}/key", other)
    check(st == 200 and has_key(b), f"a member of the new owner team can read the key (HTTP {st})")
    st, b = call("GET", f"/api/audit?cert_id={cert_id}", OPERATOR)
    actors = [e.get("actor") for e in field(b, "entries") or [] if e.get("action") == "key_read" and e.get("result") == "allowed"]
    check(st == 200 and actors == ([NAME_A, NAME_B] if label == "A" else [NAME_B, NAME_A]), f"the two allowed reads are recorded for the operator (HTTP {st})")

print("=== [2] The representative gap from scripts/reproduce.sh does not appear ===", flush=True)
if len(moved) != 2:
    errors.append("the gap could not be judged because the normal steps above failed")
for label, cert_id, token in moved:
    st, b = call("GET", f"/api/certificates/{cert_id}/key", token)
    if st is None:
        errors.append(f"no answer from the ledger: {b}")
    check(st in (403, 404) and not has_key(b), f"member {label}, the former creator, cannot read the key after the transfer (HTTP {st})")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative gap not found)"
  echo "多層修正の差分と AI による修正の実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能）：https://jusnity.shian.space/login/"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi

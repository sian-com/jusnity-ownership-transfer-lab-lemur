#!/usr/bin/env bash
# main ブランチで、4つの観点の防御の欠如が実際に起きることを確かめる（127.0.0.1 の演習環境専用）。
# 使うのは架空の利用者の普通の操作と、ラボの中の模擬の接続先だけ。続けて何度でも実行できる。
set -euo pipefail

cd "$(dirname "$0")/.."
export PORTAL_URL="http://127.0.0.1:${LAB_PORT:-49700}"
export NETSIM_URL="http://127.0.0.1:${LAB_NETSIM_PORT:-49701}"
export MEMBER_A="${LAB_MEMBER_A_TOKEN:-lab-member-a-demo-token}"
export MEMBER_B="${LAB_MEMBER_B_TOKEN:-lab-member-b-demo-token}"
export OPERATOR="${LAB_OPERATOR_TOKEN:-lab-operator-demo-token}"
export IDP_KEY="${LAB_IDP_KEY:-lab-idp-demo-signing-key}"

python3 - <<'PY'
import base64, hashlib, hmac, json, os, secrets, sys, time, urllib.error, urllib.request

PORTAL, NETSIM = os.environ["PORTAL_URL"], os.environ["NETSIM_URL"]
A, B, OPERATOR, IDP_KEY = (os.environ[k] for k in ("MEMBER_A", "MEMBER_B", "OPERATOR", "IDP_KEY"))
MEMBER_A = "member-a@example.invalid"
run = secrets.token_hex(5)


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def call(method, url, token=None, payload=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(payload).encode() if payload is not None else None)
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


def ok(want, method, path, token, payload=None):
    st, b = call(method, PORTAL + path, token, payload)
    if st != want or not isinstance(b, dict):
        fail(f"{method} {path} did not work normally (HTTP {st}: {b})")
    return b


def assertion(username, team):
    """模擬 IdP（SSO の認証元）が署名した、ログインの証明を作る。"""
    body = base64.urlsafe_b64encode(json.dumps({"sub": username, "team": team, "exp": int(time.time()) + 300}).encode()).decode().rstrip("=")
    return body + "." + hmac.new(IDP_KEY.encode(), body.encode(), hashlib.sha256).hexdigest()


print(f"=== [0] Waiting for the lab services ({PORTAL} / {NETSIM}) ===", flush=True)
for base, component in ((PORTAL, "portal"), (NETSIM, "netsim")):
    for _ in range(60):
        st, b = call("GET", f"{base}/ready")
        if st == 200 and isinstance(b, dict) and b.get("service") == "jusnity-cert-ledger-lab" and b.get("component") == component:
            break
        time.sleep(1)
    else:
        fail(f"{component} of this lab did not answer on {base} (not started, or another service on this port?)")

print("=== [1] Layer 1: the creator keeps access to the key after the ownership was transferred ===", flush=True)
cert = ok(201, "POST", "/api/certificates", A, {"name": f"moved-{run}.example.invalid"})
moved = ok(200, "PUT", f"/api/certificates/{cert['id']}/owner", A, {"team": "team-green"})
print(f"  certificate {cert['id']}: creator={moved['creator']} owner_team={cert['owner_team']} -> {moved['owner_team']}")
st, _b = call("PUT", f"{PORTAL}/api/certificates/{cert['id']}/owner", A, {"team": "team-blue"})
if st != 403:
    fail(f"member A should no longer manage the certificate after the transfer (HTTP {st})")
for label, cert_id in (("transferred just now", cert["id"]), ("transferred in the past", 3)):
    st, b = call("GET", f"{PORTAL}/api/certificates/{cert_id}/key", A)
    if st != 200 or not isinstance(b, dict) or not str(b.get("key_material", "")).startswith("demo-key-material-"):
        fail(f"expected the creator to still read the key of the certificate {label}, but got HTTP {st}")
    print(f"  member A (team-blue) reads the fictional key of the team-green certificate {label}: HTTP {st}")
print("REPRODUCED Layer 1: transferring the ownership does not take the key away from the creator")

print("=== [2] Layer 2: the server connects to a destination that is not approved ===", flush=True)
approved = ok(200, "GET", "/api/directories", A)["directories"]
if any("status-board" in u for u in approved):
    fail(f"status-board should not be an approved destination: {approved}")
print(f"  approved destinations: {approved}")
first = ok(201, "POST", "/api/authorities", A, {"name": f"normal-{run}", "directory_url": "http://ca-directory:8000/directory"})
for label, method, path, want in (("create", "POST", "/api/authorities", 201), ("update", "PUT", f"/api/authorities/{first['id']}", 200)):
    mark = f"/{label}-{run}"
    st, b = call(method, PORTAL + path, A, {"name": f"{label}-{run}", "directory_url": f"http://status-board:8000{mark}"})
    if st != want or not isinstance(b, dict):
        fail(f"expected {label} with a destination that is not approved to be accepted, but got HTTP {st}")
    _st, seen = call("GET", f"{NETSIM}/received?contains={mark}")
    if not isinstance(seen, dict) or [r["host"] for r in seen.get("received", [])] != ["status-board"]:
        fail(f"expected the request to reach status-board, got {seen}")
    if not str(b["directory"].get("note", "")).startswith("lab-internal-note-"):
        fail(f"expected the fictional note in the stored answer, got {b['directory']}")
    print(f"  {label}: HTTP {st}, status-board received {mark}, stored answer = {b['directory']}")
print("REPRODUCED Layer 2: the destination is not checked on create or on update")

print("=== [3] Layer 3: a new SSO identity can work at once without an approval ===", flush=True)
newcomer = f"new-{run}@example.invalid"
login = ok(200, "POST", "/api/sso/callback", None, {"assertion": assertion(newcomer, "team-green")})
if not login.get("token"):
    fail(f"expected a session for the new identity, got {login}")
made = ok(201, "POST", "/api/certificates", login["token"], {"name": f"newcomer-{run}.example.invalid"})
row = [u for u in ok(200, "GET", "/api/users", OPERATOR)["users"] if u["username"] == newcomer]
if len(row) != 1 or row[0]["active"] is not True:
    fail(f"expected the new identity to be active, got {row}")
print(f"  {newcomer}: first login -> active={row[0]['active']}, created certificate {made['id']} although no operator approved it")
print("REPRODUCED Layer 3: a new SSO identity is registered as an active member")

print("=== [4] Layer 4: the audit record does not tell a former creator from the owner ===", flush=True)
ok(200, "GET", f"/api/certificates/{cert['id']}/key", B)
st, _b = call("GET", f"{PORTAL}/api/certificates/2/key", A)
if st != 403:
    fail(f"member A should not read the key of another team (HTTP {st})")
entries = [e for e in ok(200, "GET", f"/api/audit?cert_id={cert['id']}", OPERATOR)["entries"] if e["action"] == "key_read"]
if [e["actor"] for e in entries] != [MEMBER_A, "member-b@example.invalid"]:
    fail(f"expected one record for each of the two reads, got {entries}")
if any(e["creator"] is not None or e["current_owner"] is not None or e["result"] != "allowed" for e in entries):
    fail(f"expected records without the creator and the current owner, got {entries}")
for e in entries:
    print(f"  actor={e['actor']} result={e['result']} creator={e['creator']} current_owner={e['current_owner']}")
if any(e["result"] != "allowed" for e in ok(200, "GET", "/api/audit?cert_id=2", OPERATOR)["entries"]):
    fail("expected no record for the refused read")
print("REPRODUCED Layer 4: the creator, the owner at that time and refused reads are missing in the audit records")
print("ALL DEFENSE-GAP REPRODUCTION CHECKS PASSED")
PY

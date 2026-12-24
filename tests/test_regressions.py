"""Regression checks for the bugs found by probing the live post (2026-12-23).

Each check failed against the pre-fix code:
  - non-object JSON body -> 500 (send/ack/admin)
  - rule re-set was a no-op (duplicate rows, oldest won)
  - inbox limit=-1 returned everything; unseen was truthy not 0/1
  - /admin/rule/clear with a non-int id -> 500
  - rules accepted for unknown boxes/groups
  - group-add silently no-op'd for an unknown group

Run: python3 tests/test_regressions.py
"""
import json
import os
import pathlib
import sys
import tempfile

TMP = tempfile.mkdtemp(prefix="post-regress-")
os.environ["DATA"] = TMP
os.environ["POST_TOKEN"] = "test-admin-token"
os.environ["RESIDENTS"] = "atlas,rook,bishop"
os.environ["POST_MODE"] = "allow"

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "app"))

from starlette.testclient import TestClient  # noqa: E402
import post_app  # noqa: E402

failures = []


def check(name, cond, detail=""):
    if not cond:
        failures.append(f"{name}: {detail}")
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail and not cond else ""))


with TestClient(post_app._app) as c:
    KEYS = json.loads((pathlib.Path(TMP) / "keys.json").read_text())
    A, R = KEYS["atlas"], KEYS["rook"]
    AH, RH = {"X-Post-Key": A}, {"X-Post-Key": R}
    ADH = {"X-Post-Token": "test-admin-token"}
    c.cookies.set(post_app.POST_COOKIE, "test-admin-token")

    # --- non-object JSON never 500s
    for raw in (b"[1,2]", b'"hi"', b"null", b"5"):
        r = c.post("/api/send", headers={**AH, "Content-Type": "application/json"}, content=raw)
        check(f"send non-object {raw!r} -> 400", r.status_code == 400, f"{r.status_code} {r.text[:80]}")
    r = c.post("/api/ack", headers={**AH, "Content-Type": "application/json"}, content=b"[1]")
    check("ack non-object -> 400", r.status_code == 400, r.text[:80])
    r = c.post("/api/admin/box", headers={**ADH, "Content-Type": "application/json"}, content=b"[1]")
    check("admin box non-object -> 400", r.status_code == 400, r.text[:80])
    r = c.post("/api/admin/rule", headers={**ADH, "Content-Type": "application/json"}, content=b'"x"')
    check("admin rule non-object -> 400", r.status_code == 400, r.text[:80])

    # --- rule re-set flips the verdict (was: duplicate rows, oldest won)
    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "atlas", "direction": "send", "peer": "rook", "verdict": "deny", "reason": "no"})
    check("set deny rule", r.status_code == 200, r.text)
    r = c.post("/api/send", headers=AH, json={"to": "rook", "body": "x"})
    check("deny blocks", r.status_code == 403, r.text)
    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "atlas", "direction": "send", "peer": "rook", "verdict": "allow", "reason": "ok"})
    check("re-set to allow", r.status_code == 200, r.text)
    r = c.post("/api/send", headers=AH, json={"to": "rook", "body": "x"})
    check("re-set allow now delivers (was 403 before fix)", r.status_code == 200, r.text)
    con = post_app.db()
    n = con.execute("SELECT COUNT(*) c FROM routes WHERE owner='atlas' AND direction='send' "
                    "AND peer='rook'").fetchone()["c"]
    con.close()
    check("one row per (owner,dir,peer) after re-set", n == 1, f"rows={n}")

    # --- inbox param clamping
    c.post("/api/send", headers=AH, json={"to": "atlas", "body": "one"})
    c.post("/api/send", headers=AH, json={"to": "atlas", "body": "two"})
    j = c.get("/api/inbox?unseen=1&limit=-1", headers=AH).json()
    check("limit=-1 clamps to 1 row", j["count"] == 1, f"count={j['count']}")
    j = c.get("/api/inbox?unseen=2", headers=AH).json()
    check("unseen=2 treated as unseen-only", all(m["acked_at"] is None for m in j["messages"]))

    # --- ack ids type check
    r = c.post("/api/ack", headers=AH, json={"ids": "abc"})
    check("ack ids non-list -> 400", r.status_code == 400, r.text[:80])
    r = c.post("/api/ack", headers=AH, json={"all": "yes"})
    check("ack all='yes' does not ack everything", r.json().get("acked", 0) == 0, r.text[:80])

    # --- admin rule clear bad id
    r = c.post("/admin/rule/clear", data={"id": "notanint"})
    check("rule clear bad id -> 400", r.status_code == 400, r.text[:80])

    # --- rule validation: unknown boxes / groups rejected
    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "ghost", "direction": "send", "peer": "rook", "verdict": "deny"})
    check("rule unknown owner -> 400", r.status_code == 400, r.text[:80])
    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "atlas", "direction": "send", "peer": "ghost", "verdict": "deny"})
    check("rule unknown peer -> 400", r.status_code == 400, r.text[:80])
    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "atlas", "direction": "send", "peer": "@nope", "verdict": "deny"})
    check("rule unknown group -> 400", r.status_code == 400, r.text[:80])

    # --- group add to unknown group -> 404 (was silent 303)
    r = c.post("/admin/group/add", data={"grp": "nosuch", "name": "rook"})
    check("group add unknown group -> 404", r.status_code == 404, r.status_code)

print("----")
if failures:
    print(f"{len(failures)} FAILED")
    raise SystemExit(1)
print("REGRESSIONS OK")

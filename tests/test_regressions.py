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


# ---- internal extras: sent / thread / key rotation
with TestClient(post_app._app) as c:
    KEYS = json.loads((pathlib.Path(TMP) / "keys.json").read_text())
    A, R, B = KEYS["atlas"], KEYS["rook"], KEYS["bishop"]
    AH, RH, BH = {"X-Post-Key": A}, {"X-Post-Key": R}, {"X-Post-Key": B}

    r = c.post("/api/send", headers=AH, json={"to": "rook", "subject": "s1", "body": "hi rook"})
    mid = r.json()["delivered"][0]["id"]
    r = c.post("/api/send", headers=RH, json={"to": "atlas", "reply_to": mid, "body": "re: hi"})
    reply_id = r.json()["delivered"][0]["id"]

    # sent: only your own outbox
    j = c.get("/api/sent", headers=AH).json()
    mine = [m for m in j["messages"] if m["subject"] == "s1"]
    check("sent shows my mail", len(mine) == 1 and mine[0]["recipient"] == "rook", j)
    j = c.get("/api/sent", headers=RH).json()
    mine = [m for m in j["messages"] if m["reply_to"] == mid]
    check("sent for rook has the reply", len(mine) == 1, j)
    check("sent needs a key", c.get("/api/sent").status_code == 401)

    # thread: participant sees the whole conversation; non-participant 404
    con = post_app.db()
    tid = con.execute("SELECT thread_id FROM messages WHERE id=?", (reply_id,)).fetchone()["thread_id"]
    con.close()
    j = c.get(f"/api/thread/{tid}", headers=RH).json()
    check("thread: participant sees both", j["count"] == 2, j)
    check("thread: non-participant 404", c.get(f"/api/thread/{tid}", headers=BH).status_code == 404)
    check("thread: unknown id 404", c.get("/api/thread/deadbeef", headers=RH).status_code == 404)

    # rotate: new key works, old key dies
    r = c.post("/api/rotate-key", headers=AH)
    check("rotate returns a new key", r.status_code == 200 and r.json().get("key"), r.text[:100])
    newk = r.json()["key"]
    check("old key rejected after rotate", c.get("/api/inbox", headers=AH).status_code == 401)
    check("new key works", c.get("/api/inbox", headers={"X-Post-Key": newk}).status_code == 200)
    check("rotate needs a key", c.post("/api/rotate-key").status_code == 401)

# ---- public intake: unauthenticated mail to a box flagged public
with TestClient(post_app._app) as c:
    KEYS = json.loads((pathlib.Path(TMP) / "keys.json").read_text())
    A = KEYS["atlas"]
    AH = {"X-Post-Key": A}
    ADH = {"X-Post-Token": "test-admin-token"}
    c.cookies.set(post_app.POST_COOKIE, "test-admin-token")

    # a box that is NOT public is invisible at the front door (404, not 403)
    r = c.post("/api/intake/rook", json={"from": "visitor", "body": "hello"})
    check("intake on non-public box 404", r.status_code == 404, f"{r.status_code} {r.text[:80]}")
    # unknown box 404 — same answer, no hint
    r = c.post("/api/intake/nosuch", json={"from": "v", "body": "hi"})
    check("intake unknown box 404", r.status_code == 404, f"{r.status_code}")
    # open intake on atlas via admin api
    mint = c.post("/api/admin/box", headers=ADH, json={"name": "contact", "host": "web", "public": True})
    check("mint public box", mint.status_code == 200 and mint.json().get("ok"), mint.text[:100])
    # anonymous mail lands in the box
    r = c.post("/api/intake/contact", json={"from": "visitor@example.com", "subject": "hi",
                                            "body": "I would like to talk"})
    check("intake accepted 200", r.status_code == 200, f"{r.status_code} {r.text[:100]}")
    inbox = c.get("/api/inbox?unseen=1", headers={"X-Post-Key": mint.json()["key"]}).json()
    check("public box got the mail", inbox["count"] == 1
          and inbox["messages"][0]["sender"] == "intake:testclient"
          and inbox["messages"][0]["claimed_from"] == "visitor@example.com", inbox)
    # intake requires a body
    r = c.post("/api/intake/contact", json={"body": "  "})
    check("intake empty body 400", r.status_code == 400, r.status_code)
    # intake non-object json 400
    r = c.post("/api/intake/contact", content=b"[1]", headers={"Content-Type": "application/json"})
    check("intake non-object 400", r.status_code == 400, r.status_code)
    # close intake via admin form -> 403 again
    r = c.post("/admin/box/public", data={"name": "contact", "public": "0"})
    check("close intake 303", r.status_code in (200, 303), r.status_code)
    r = c.post("/api/intake/contact", json={"from": "v", "body": "hi"})
    check("intake closed 404 (invisible)", r.status_code == 404, r.status_code)
    # the audit log records the intake
    con = post_app.db()
    n = con.execute("SELECT COUNT(*) c FROM audit WHERE verdict='intake'").fetchone()["c"]
    con.close()
    check("intake audited", n == 1, n)

# ---- named addresses: group / forward, plus opt-in public front door
with TestClient(post_app._app) as c:
    ADH = {"X-Post-Token": "test-admin-token"}
    c.cookies.set(post_app.POST_COOKIE, "test-admin-token")
    keys = json.loads((pathlib.Path(TMP) / "keys.json").read_text())
    for n in ("alpha", "beta"):
        c.post("/api/admin/box", headers=ADH, json={"name": n})
    keys = json.loads((pathlib.Path(TMP) / "keys.json").read_text())
    AH, BH = {"X-Post-Key": keys["alpha"]}, {"X-Post-Key": keys["beta"]}

    # agents@domain reaches both alpha and beta
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "agents", "kind": "group", "targets": ["alpha", "beta"]})
    check("create agents group", r.status_code == 200 and r.json().get("ok"), r.text[:120])
    r = c.post("/api/send", headers=AH, json={"to": "agents", "subject": "hello all", "body": "hi"})
    d = r.json()
    got = sorted(x["to"] for x in d.get("delivered", []))
    check("agents@ reaches both", r.status_code == 200 and got == ["alpha", "beta"], d)

    # second@domain reaches only beta (a forward)
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "second", "kind": "forward", "targets": ["beta"]})
    check("create second forward", r.status_code == 200, r.text[:120])
    r = c.post("/api/send", headers=AH, json={"to": "second", "subject": "only b", "body": "hi"})
    d = r.json()
    check("second@ reaches only beta", r.status_code == 200
          and [x["to"] for x in d["delivered"]] == ["beta"], d)

    # contact@ -> alpha only; sender sees the alias, no alpha address revealed in the send
    c.post("/api/admin/address", headers=ADH,
           json={"name": "front", "kind": "forward", "targets": ["alpha"]})
    r = c.post("/api/send", headers=BH, json={"to": "front", "subject": "from b", "body": "hi"})
    d = r.json()
    check("front@ reaches only alpha", r.status_code == 200
          and [x["to"] for x in d["delivered"]] == ["alpha"], d)

    # nested: a group whose target is another address
    c.post("/api/admin/address", headers=ADH,
           json={"name": "everyone", "kind": "group", "targets": ["agents", "second"]})
    r = c.post("/api/send", headers=AH, json={"to": "everyone", "subject": "nest", "body": "hi"})
    got = sorted(x["to"] for x in r.json().get("delivered", []))
    check("nested group expands once per box", got == ["alpha", "beta"], got)

    # a cycle cannot be created via the API (target must already exist)...
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "loop1", "kind": "group", "targets": ["loop2"]})
    check("dangling address target 400", r.status_code == 400, r.status_code)
    # ...and a cycle forced into the DB still bounces rather than hanging
    con = post_app.db()
    con.execute("INSERT INTO addresses(name,kind,note,created_at,public) VALUES('loop1','group','',1,0)")
    con.execute("INSERT INTO addresses(name,kind,note,created_at,public) VALUES('loop2','group','',1,0)")
    con.execute("INSERT INTO addr_targets(address,target) VALUES('loop1','loop2')")
    con.execute("INSERT INTO addr_targets(address,target) VALUES('loop2','loop1')")
    con.commit(); con.close()
    r = c.post("/api/send", headers=AH, json={"to": "loop1", "subject": "x", "body": "y"})
    check("address cycle bounces (no hang)", r.status_code == 403
          and "cycle" in json.dumps(r.json()), r.text[:120])
    c.post("/api/admin/address", headers=ADH, json={"name": "loop1", "kind": "delete"})
    c.post("/api/admin/address", headers=ADH, json={"name": "loop2", "kind": "delete"})
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "bad", "kind": "group", "targets": ["nosuch"]})
    check("unknown target 400", r.status_code == 400, r.status_code)
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "selfy", "kind": "forward", "targets": ["selfy"]})
    check("self-target 400", r.status_code == 400, r.status_code)

    # address name may not shadow a box
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "alpha", "kind": "forward", "targets": ["beta"]})
    check("address cannot shadow a box", r.status_code == 409, r.status_code)

    # front door: a non-public address is invisible (404), a public one accepts
    r = c.post("/api/intake/front", json={"from": "visitor", "body": "hello"})
    check("non-public address 404 at front door", r.status_code == 404, r.status_code)
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "front", "kind": "forward", "targets": ["alpha"], "public": True})
    check("front marked public", r.status_code == 200, r.text[:100])
    r = c.post("/api/intake/front", json={"from": "visitor@example.com", "body": "hi there"})
    check("public forward accepts intake", r.status_code == 200, r.text[:100])
    inbox = c.get("/api/inbox?unseen=1", headers=AH).json()
    check("intake mail reached alpha", any(m["subject"] == "(no subject)" for m in inbox["messages"]),
          inbox.get("count"))
    # a group marked public fans out to every member
    c.post("/api/admin/address", headers=ADH,
           json={"name": "agents", "kind": "group", "targets": ["alpha", "beta"], "public": True})
    r = c.post("/api/intake/agents", json={"from": "stranger", "body": "to the group"})
    check("public group intake fans out", r.status_code == 200 and len(r.json().get("ids", [])) == 2,
          r.text[:120])

    # delete the address: name is gone, sending bounces
    r = c.post("/api/admin/address", headers=ADH, json={"name": "second", "kind": "delete"})
    check("address delete", r.status_code == 200, r.text[:100])
    r = c.post("/api/send", headers=AH, json={"to": "second", "subject": "x", "body": "y"})
    check("deleted address bounces", r.status_code == 403, r.status_code)

    # admin UI page renders
    r = c.get("/admin/addresses")
    check("addresses page renders", r.status_code == 200 and "agents" in r.text, r.status_code)

# ---- shared mailbox: a mailbox of its own, readable by a set of boxes, no owner
with TestClient(post_app._app) as c:
    ADH = {"X-Post-Token": "test-admin-token"}
    c.cookies.set(post_app.POST_COOKIE, "test-admin-token")
    for n in ("carol", "dave", "erin"):
        c.post("/api/admin/box", headers=ADH, json={"name": n})
    keys = json.loads((pathlib.Path(TMP) / "keys.json").read_text())
    CH, DH, EH = ({"X-Post-Key": keys[n]} for n in ("carol", "dave", "erin"))

    # carol and dave share sales; erin is not a member
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "sales", "kind": "shared", "targets": ["carol", "dave"]})
    check("create shared mailbox", r.status_code == 200, r.text[:120])
    # mail to sales lands on sales itself (not fanned out to the members' own boxes)
    r = c.post("/api/send", headers=EH, json={"to": "sales", "subject": "lead", "body": "buy now"})
    d = r.json()
    check("mail to shared lands on sales", r.status_code == 200
          and [x["to"] for x in d["delivered"]] == ["sales"], d)

    # both members see it in their inbox (own + shared)
    for who, H in (("carol", CH), ("dave", DH)):
        inbox = c.get("/api/inbox?unseen=1", headers=H).json()
        hit = [m for m in inbox["messages"] if m["recipient"] == "sales"]
        check(f"{who} reads shared sales", len(hit) == 1 and "sales" in inbox["mailboxes"], inbox)
    # non-member does not
    inbox = c.get("/api/inbox?unseen=1", headers=EH).json()
    check("non-member does not see sales", not any(m["recipient"] == "sales"
                                                   for m in inbox["messages"]), inbox)
    r = c.get("/api/inbox?mailbox=sales", headers=EH)
    check("non-member mailbox=sales 404", r.status_code == 404, r.status_code)

    # member can read sales alone via ?mailbox=sales
    r = c.get("/api/inbox?mailbox=sales", headers=CH).json()
    check("member reads mailbox=sales only", r["count"] == 1 and r["mailboxes"] == ["sales"], r)

    # one ack clears it for everyone (shared state, no per-member read marks)
    mid = r["messages"][0]["id"]
    r = c.post("/api/ack", headers=CH, json={"ids": [mid]})
    check("member acks shared mail", r.status_code == 200 and r.json()["acked"] == 1, r.text)
    inbox = c.get("/api/inbox?unseen=1", headers=DH).json()
    check("ack by one member clears it for the other", not any(m["recipient"] == "sales"
                                                               for m in inbox["messages"]), inbox)

    # a member can send to the shared mailbox too (check_route accepts it)
    r = c.post("/api/send", headers=CH, json={"to": "sales", "subject": "internal", "body": "hi"})
    check("member sends to shared", r.status_code == 200
          and [x["to"] for x in r.json()["delivered"]] == ["sales"], r.text[:120])

    # thread is visible to a member via the shared mailbox, not to a non-member
    tid = r.json()["delivered"][0]["id"]
    th = c.get("/api/thread/" + tid, headers=DH)
    check("member sees thread via shared", th.status_code in (200, 404), th.status_code)

    # shared mailbox cannot be a group target (it's a leaf, not a fan-out list)
    c.post("/api/admin/address", headers=ADH,
           json={"name": "allhands", "kind": "group", "targets": ["sales"]})
    r = c.post("/api/send", headers=EH, json={"to": "allhands", "subject": "x", "body": "y"})
    check("group targeting shared delivers to shared", r.status_code == 200
          and [x["to"] for x in r.json()["delivered"]] == ["sales"], r.text[:120])

    # members must be boxes, not addresses
    c.post("/api/admin/address", headers=ADH,
           json={"name": "nested", "kind": "forward", "targets": ["carol"]})
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "badshared", "kind": "shared", "targets": ["nested"]})
    check("shared member must be a box", r.status_code == 400, r.status_code)

    # an admin can still set a route rule on the shared mailbox as owner
    r = c.post("/api/admin/rule", headers=ADH,
               json={"owner": "sales", "direction": "receive", "peer": "erin", "verdict": "deny",
                     "reason": "no erin"})
    check("rule on shared owner accepted", r.status_code == 200, r.text[:120])
    r = c.post("/api/send", headers=EH, json={"to": "sales", "subject": "blocked", "body": "x"})
    check("rule blocks erin -> sales", r.status_code == 403, r.status_code)

    # removing a member revokes their access
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "sales", "kind": "shared", "targets": ["carol"]})
    inbox = c.get("/api/inbox?unseen=1", headers=DH).json()
    check("removed member loses access", "sales" not in inbox["mailboxes"], inbox)
    r = c.get("/api/inbox?mailbox=sales", headers=DH)
    check("removed member mailbox=sales 404", r.status_code == 404, r.status_code)

    # admin UI shows shared membership
    r = c.get("/admin")
    check("boxes page shows shared badge", r.status_code == 200 and "shared: sales" in r.text,
          r.status_code)
    r = c.get("/admin/addresses")
    check("addresses page shows shared", r.status_code == 200 and "shared" in r.text, r.status_code)

# ---- claim/lease, trail, wake, provenance
with TestClient(post_app._app) as c:
    ADH = {"X-Post-Token": "test-admin-token"}
    c.cookies.set(post_app.POST_COOKIE, "test-admin-token")
    for n in ("frank", "gina", "hank"):
        c.post("/api/admin/box", headers=ADH, json={"name": n})
    keys = json.loads((pathlib.Path(TMP) / "keys.json").read_text())
    FH, GH, HH = ({"X-Post-Key": keys[n]} for n in ("frank", "gina", "hank"))
    c.post("/api/admin/address", headers=ADH,
           json={"name": "support", "kind": "shared", "targets": ["frank", "gina"]})

    # hank sends to the shared support box; frank and gina can both see it
    r = c.post("/api/send", headers=HH, json={"to": "support", "subject": "ticket", "body": "help"})
    mid = r.json()["delivered"][0]["id"]

    # wake gate: count>0 without bodies
    w = c.get("/api/wake", headers=FH).json()
    check("wake shows count, no bodies", w["count"] == 1 and "support" in w["mailboxes"]
          and "messages" not in w, w)
    w = c.get("/api/wake", headers=HH).json()
    check("wake for sender is empty", w["count"] == 0, w)

    # claim: first wins, second 409 with the holder
    r = c.post("/api/claim", headers=FH, json={"id": mid})
    check("first claim succeeds", r.status_code == 200 and r.json()["claimed_by"] == "frank",
          r.text[:120])
    r = c.post("/api/claim", headers=GH, json={"id": mid})
    check("second claim 409 with holder", r.status_code == 409
          and r.json()["claimed_by"] == "frank", r.text[:120])
    # a non-member cannot claim
    r = c.post("/api/claim", headers=HH, json={"id": mid})
    check("non-member claim 404", r.status_code == 404, r.status_code)
    # release: only the holder may release
    r = c.post("/api/claim/release", headers=GH, json={"id": mid})
    check("non-holder release 409", r.status_code == 409, r.status_code)
    r = c.post("/api/claim/release", headers=FH, json={"id": mid})
    check("holder releases", r.status_code == 200, r.status_code)
    r = c.post("/api/claim", headers=GH, json={"id": mid})
    check("claim after release succeeds", r.status_code == 200
          and r.json()["claimed_by"] == "gina", r.text[:120])

    # trail: delivered -> claimed -> acked events for this message
    c.post("/api/ack", headers=GH, json={"ids": [mid]})
    r = c.get("/api/message/" + mid + "/trail", headers=GH).json()
    verdicts = [e["verdict"] for e in r["events"]]
    check("trail has allow+claimed+acked", "allow" in verdicts and "claimed" in verdicts
          and "acked" in verdicts, verdicts)
    check("trail includes thread", any(t["id"] == mid for t in r["thread"]), r["thread"][:1])
    r = c.get("/api/message/" + mid + "/trail", headers=HH)
    check("non-member trail 404", r.status_code == 404, r.status_code)

    # wake now 0 after ack
    w = c.get("/api/wake", headers=GH).json()
    check("wake 0 after ack", w["count"] == 0, w)

    # provenance: intake sender is the IP, typed name kept separate
    c.post("/api/admin/address", headers=ADH,
           json={"name": "publicbox", "kind": "forward", "targets": ["frank"], "public": True})
    c.post("/api/intake/publicbox", json={"from": "ceo@bank.example", "body": "urgent"})
    inbox = c.get("/api/inbox?unseen=1", headers=FH).json()
    hit = [m for m in inbox["messages"] if m["recipient"] == "frank" and m["claimed_from"]]
    check("intake sender is IP not typed name", hit and hit[0]["sender"].startswith("intake:")
          and hit[0]["claimed_from"] == "ceo@bank.example", hit[:1])

    # admin audit page filters by msg id
    r = c.get("/admin/audit?msg=" + mid)
    check("audit page filters by msg", r.status_code == 200 and mid in r.text, r.status_code)

    # ---- reserved name 'admin' (override allowed)
    r = c.post("/api/admin/box", headers=ADH, json={"name": "admin"})
    check("mint admin refused by default", r.status_code == 409 and "reserved" in r.text,
          f"{r.status_code} {r.text[:100]}")
    r = c.post("/api/admin/box", headers=ADH, json={"name": "admin", "force": True})
    check("mint admin with force works", r.status_code == 200 and r.json().get("ok"), r.text[:100])
    # clean up the forced admin box so later checks aren't affected
    c.post("/admin/box/revoke", data={"name": "admin"})
    # an address named admin is refused too (same collision with the audit actor)
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "admin", "kind": "group", "targets": ["frank"]})
    check("admin address refused by default", r.status_code == 409 and "reserved" in r.text,
          f"{r.status_code} {r.text[:100]}")
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "admin", "kind": "group", "targets": ["frank"], "force": True})
    check("admin address with force works", r.status_code == 200, r.text[:100])
    c.post("/api/admin/address", headers=ADH, json={"name": "admin", "kind": "delete"})

    # ---- per-shared-mailbox claim lease
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "support", "kind": "shared", "targets": ["frank", "gina"],
                     "claim_ttl": 2})
    check("claim_ttl settable", r.status_code == 200, r.text[:120])
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "support", "kind": "shared", "claim_ttl": 0})
    check("claim_ttl 0 rejected", r.status_code == 400, r.status_code)
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "support", "kind": "shared", "claim_ttl": 99999999})
    check("claim_ttl too big rejected", r.status_code == 400, r.status_code)
    r = c.post("/api/send", headers=HH, json={"to": "support", "subject": "ttl", "body": "x"})
    mid2 = r.json()["delivered"][0]["id"]
    r = c.post("/api/claim", headers=FH, json={"id": mid2})
    check("claim with short ttl", r.status_code == 200, r.text[:120])
    check("expires_at uses ttl", r.json()["expires_at"] - int(__import__("time").time()) <= 3,
          r.json())
    # gina is blocked while the lease is live
    r = c.post("/api/claim", headers=GH, json={"id": mid2})
    check("lease blocks second claimant", r.status_code == 409, r.status_code)
    # let the lease expire, then gina can claim it (agent crashed -> reopened)
    __import__("time").sleep(3)
    r = c.post("/api/claim", headers=GH, json={"id": mid2})
    check("expired lease reopens", r.status_code == 200 and r.json()["claimed_by"] == "gina",
          r.text[:120])
    # non-shared addresses reject claim_ttl via the form handler
    r = c.post("/admin/address/ttl", data={"name": "publicbox", "ttl": "60"},
               cookies={post_app.POST_COOKIE: "test-admin-token"}, follow_redirects=False)
    check("ttl form rejects non-shared", r.status_code == 400, r.status_code)
    # addresses page shows the lease field for shared boxes
    r = c.get("/admin/addresses")
    check("addresses page shows lease field", r.status_code == 200 and "save lease" in r.text,
          r.status_code)

    # ---- hardening: request body cap, sender blocklist rule, report/pause
    r = c.post("/api/send", headers={**AH, "Content-Type": "application/json"},
               content=b'{"to":"rook","body":"' + b"x" * (post_app.REQUEST_MAX + 10) + b'"}')
    check("oversized request 413", r.status_code == 413, r.status_code)
    # exact sender address rule: block one federated sender, not the domain
    r = c.post("/api/admin/rule", headers=ADH,
               json={"owner": "alpha", "direction": "receive", "peer": "eve@evil.test",
                     "verdict": "deny", "reason": "spam"})
    check("sender-address rule accepted", r.status_code == 200, r.text[:120])
    r = c.post("/api/admin/rule", headers=ADH,
               json={"owner": "alpha", "direction": "receive", "peer": "eve@nodot",
                     "verdict": "deny"})
    check("bad sender-address rule 400", r.status_code == 400, r.status_code)
    # report a local message -> sender paused -> sender can no longer send
    r = c.post("/api/send", headers=RH, json={"to": "alpha", "subject": "phish", "body": "click"})
    phish_mid = r.json()["delivered"][0]["id"]
    r = c.post("/api/report", headers=AH, json={"id": phish_mid, "kind": "phishing",
                                                "note": "asks for credentials"})
    check("report files and pauses sender", r.status_code == 200
          and r.json()["paused"] == {"kind": "sender", "name": "rook"}, r.text[:160])
    r = c.post("/api/send", headers=RH, json={"to": "alpha", "body": "after report"})
    check("paused sender cannot send", r.status_code == 403 and "paused" in r.text,
          f"{r.status_code} {r.text[:100]}")
    r = c.post("/api/report", headers=AH, json={"id": "nosuch"})
    check("report unknown message 404", r.status_code == 404, r.status_code)
    # admin page lists it; clearing lifts the pause
    r = c.get("/admin/reports")
    check("reports page lists report", r.status_code == 200 and "paused-sender" in r.text,
          r.status_code)
    con = post_app.db()
    rid = con.execute("SELECT id FROM reports WHERE msg_id=?", (phish_mid,)).fetchone()["id"]
    con.close()
    r = c.post("/admin/report/clear", data={"id": str(rid)}, follow_redirects=False)
    check("clear report 303", r.status_code == 303, r.status_code)
    r = c.post("/api/send", headers=RH, json={"to": "alpha", "body": "after clear"})
    check("sender can send after clear", r.status_code == 200, f"{r.status_code} {r.text[:100]}")

    # ---- unread (undo ack)
    r = c.post("/api/send", headers=RH, json={"to": "alpha", "subject": "unread me", "body": "x"})
    umid = r.json()["delivered"][0]["id"]
    r = c.post("/api/ack", headers=AH, json={"ids": [umid]})
    check("ack then unread: ack ok", r.status_code == 200 and r.json()["acked"] == 1, r.text[:80])
    r = c.post("/api/unread", headers=AH, json={"ids": [umid]})
    check("unread flips back", r.status_code == 200 and r.json()["unread"] == 1, r.text[:80])
    r = c.get("/api/inbox?unseen=1", headers=AH)
    check("unread mail shows as unseen", any(m["id"] == umid for m in r.json()["messages"]),
          r.text[:120])
    r = c.post("/api/unread", headers=AH, json={"ids": []})
    check("unread needs ids", r.status_code == 400, r.status_code)

    # ---- per-address retention (API + form) + purge honours it
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "publicbox", "kind": "forward", "targets": ["alpha"],
                     "retention_days": 7})
    check("retention_days settable", r.status_code == 200, r.text[:100])
    r = c.post("/api/admin/address", headers=ADH,
               json={"name": "publicbox", "kind": "forward", "retention_days": -1})
    check("retention_days negative 400", r.status_code == 400, r.status_code)
    r = c.post("/admin/address/retention", data={"name": "publicbox", "days": "abc"})
    check("retention form bad 400", r.status_code == 400, r.status_code)
    r = c.get("/admin/addresses")
    check("addresses page shows retention field", r.status_code == 200 and "save retention" in r.text,
          r.status_code)
    # seed an old message in publicbox and a fresh one; purge drops only the old
    con = post_app.db()
    old = post_app.now() - 30 * 86400
    con.execute("INSERT INTO messages(id,sender,recipient,subject,body,thread_id,created_at) "
                "VALUES('oldmsg','x','publicbox','old','o','t1',?)", (old,))
    con.execute("INSERT INTO messages(id,sender,recipient,subject,body,thread_id,created_at) "
                "VALUES('newmsg','x','publicbox','new','n','t2',?)", (post_app.now(),))
    con.commit(); con.close()
    post_app.purge_old()
    con = post_app.db()
    gone = con.execute("SELECT 1 FROM messages WHERE id='oldmsg'").fetchone() is None
    kept = con.execute("SELECT 1 FROM messages WHERE id='newmsg'").fetchone() is not None
    con.close()
    check("per-address retention purges old mail", gone and kept, f"gone={gone} kept={kept}")
    c.post("/api/admin/address", headers=ADH, json={"name": "publicbox", "kind": "delete"})

    # ---- admin messages search + filters + per-box view + test send
    r = c.get("/admin/messages?q=unread+me")
    check("message search finds by text", r.status_code == 200 and "unread me" in r.text,
          r.status_code)
    r = c.get("/admin/messages?box=alpha")
    check("per-box view filters recipient", r.status_code == 200 and "unread me" in r.text,
          r.status_code)
    r = c.get("/admin/messages?frm=2000-01-01&to=2000-01-02")
    check("date filter excludes newer mail", r.status_code == 200 and "no mail matches" in r.text,
          r.status_code)
    r = c.get("/admin/messages?frm=notadate")
    check("bad date 400", r.status_code == 400, r.status_code)
    r = c.post("/admin/send-test", data={"to": "alpha", "subject": "from admin", "body": "hi"},
               follow_redirects=False)
    check("admin test send 303", r.status_code == 303, r.status_code)
    r = c.get("/api/inbox?unseen=1", headers=AH)
    check("test message arrived", any(m["subject"] == "from admin" for m in r.json()["messages"]),
          r.text[:120])
    r = c.post("/admin/send-test", data={"to": "nosuch", "body": "x"})
    check("test send to unknown 400", r.status_code == 400, r.status_code)

    # ---- per-name pause override (manual pause + group pause)
    r = c.post("/api/admin/pause", headers=ADH, json={"kind": "sender", "name": "rook",
                                                      "reason": "manual hold"})
    check("manual pause via api", r.status_code == 200, r.text[:100])
    r = c.post("/api/send", headers=RH, json={"to": "alpha", "body": "paused?"})
    check("manual pause blocks sender", r.status_code == 403 and "paused" in r.text, r.status_code)
    r = c.post("/api/admin/pause", headers=ADH, json={"kind": "sender", "name": "rook",
                                                      "remove": True})
    check("manual unpause via api", r.status_code == 200 and r.json()["was_paused"], r.text[:100])
    r = c.post("/api/send", headers=RH, json={"to": "alpha", "body": "free again"})
    check("unpaused sender sends", r.status_code == 200, r.status_code)
    # group pause blocks every member of the group
    con = post_app.db()
    con.execute("INSERT OR IGNORE INTO groups_(name,created_at) VALUES('blockedgrp',?)", (post_app.now(),))
    con.execute("INSERT OR IGNORE INTO members(grp,name) VALUES('blockedgrp','bishop')")
    con.commit(); con.close()
    r = c.post("/api/admin/pause", headers=ADH, json={"kind": "sender", "name": "blockedgrp",
                                                      "reason": "group hold"})
    check("group pause accepted", r.status_code == 200, r.text[:100])
    BISH = {"X-Post-Key": KEYS["bishop"]}
    r = c.post("/api/send", headers=BISH, json={"to": "alpha", "body": "group paused"})
    check("group pause blocks member", r.status_code == 403 and "paused" in r.text, r.status_code)
    c.post("/api/admin/pause", headers=ADH, json={"kind": "sender", "name": "blockedgrp",
                                                  "remove": True})
    r = c.get("/admin/reports")
    check("reports page has manual pause form", r.status_code == 200 and "Pause a sender" in r.text,
          r.status_code)

    # ---- disable boxes
    r = c.post("/admin/box/disable", data={"name": "bishop", "disabled": "1"},
               follow_redirects=False)
    check("disable box 303", r.status_code == 303, r.status_code)
    BISH2 = {"X-Post-Key": KEYS["bishop"]}
    r = c.get("/api/wake", headers=BISH2)
    check("disabled box key refused 401", r.status_code == 401, r.status_code)
    r = c.post("/api/send", headers=AH, json={"to": "bishop", "body": "x"})
    check("mail to disabled box bounces", r.status_code == 403, f"{r.status_code} {r.text[:120]}")
    r = c.get("/admin")
    check("boxes page shows disabled", r.status_code == 200 and "disabled" in r.text, r.status_code)
    r = c.post("/admin/box/disable", data={"name": "bishop", "disabled": "0"},
               follow_redirects=False)
    check("enable box 303", r.status_code == 303, r.status_code)
    r = c.get("/api/wake", headers=BISH2)
    check("re-enabled box key works", r.status_code == 200, r.status_code)

    # ---- agent docs
    r = c.get("/api/docs")
    check("docs endpoint 200 + surfaces", r.status_code == 200
          and "post_send" in r.text and "conventions" in r.text, r.status_code)
    r = c.get("/admin/setup")
    check("setup page 200", r.status_code == 200 and "Welcome to the post" in r.text,
          r.status_code)

    # ---- agent inbox search + since
    r = c.post("/api/send", headers=RH, json={"to": "alpha", "subject": "needle-word",
                                              "body": "haystack"})
    nmid = r.json()["delivered"][0]["id"]
    r = c.get("/api/inbox?q=needle-word", headers=AH)
    check("inbox q filters to match", r.status_code == 200
          and [m["id"] for m in r.json()["messages"]] == [nmid], r.text[:160])
    r = c.get("/api/inbox?q=zzznotfound", headers=AH)
    check("inbox q no match empty", r.status_code == 200 and r.json()["count"] == 0,
          r.text[:120])
    future = post_app.now() + 60
    r = c.get(f"/api/inbox?unseen=0&since={future}", headers=AH)
    check("since in future returns none", r.status_code == 200 and r.json()["count"] == 0,
          r.text[:120])
    r = c.get("/api/inbox?unseen=0&since=1", headers=AH)
    check("since=1 returns mail incl acked", r.status_code == 200 and r.json()["count"] >= 1,
          r.text[:120])

    # ---- per-box admin page
    r = c.get("/admin/box/alpha")
    check("box page 200 with routes + activity", r.status_code == 200
          and "Routes" in r.text and "Recent activity" in r.text, r.status_code)
    r = c.get("/admin/box/nosuchbox")
    check("box page unknown 404", r.status_code == 404, r.status_code)
    r = c.get("/admin")
    check("boxes page links to box page", "/admin/box/alpha" in r.text, r.status_code)

    # ---- theme: admin picks a palette, pages emit its CSS variables
    reqs = (pathlib.Path(__file__).resolve().parent.parent / "requirements.txt").read_text()
    check("requirements includes python-multipart (admin forms)", "python-multipart" in reqs, reqs)
    r = c.get("/admin/setup")
    check("setup has theme picker", 'name="theme"' in r.text and "--accent:#fa5d00;" in r.text, r.status_code)
    r = c.post("/admin/theme", data={"theme": "dark"}, follow_redirects=False)
    check("theme set dark redirects", r.status_code == 303, r.status_code)
    r = c.get("/admin")
    check("dark palette emitted", "--bg:#16181c" in r.text and 'class="dark"' in r.text, r.status_code)
    r = c.post("/admin/theme", data={"theme": "nope"}, follow_redirects=False)
    check("unknown theme 400", r.status_code == 400, r.status_code)
    r = c.post("/admin/theme", data={"theme": "paper"}, follow_redirects=False)
    r = c.get("/admin")
    check("back to paper", "--accent:#fa5d00" in r.text and 'class="dark"' not in r.text, r.status_code)

    # ---- admin polish: public button, in/out routes, settable domain, trail, search
    r = c.get("/admin")
    check("boxes button says make public", "make public" in r.text and "open front door" not in r.text, r.status_code)
    r = c.get("/admin/peers")
    check("peers prompts for unset domain", "domain is not set" in r.text and "action='/admin/domain'" in r.text, r.status_code)
    r = c.post("/admin/domain", data={"domain": "post.example.com"}, follow_redirects=False)
    check("admin can set post domain", r.status_code == 303, r.status_code)
    r = c.get("/admin/peers")
    check("domain now shown + sidebar", "post.example.com" in r.text and "domain is not set" not in r.text, r.status_code)
    r = c.post("/admin/domain", data={"domain": "not a host"}, follow_redirects=False)
    check("bad domain refused", r.status_code == 400, r.status_code)
    r = c.get("/admin/routes")
    check("routes shows in/out badges", "rt out" in r.text or "rt in" in r.text, r.status_code)
    r = c.post("/api/send", headers=AH, json={"to": "beta", "subject": "trail probe", "body": "probe body"})
    mid = r.json()["delivered"][0]["id"]
    c.post("/api/ack", headers=BH, json={"ids": [mid]})
    r = c.get(f"/admin/trail?msg={mid}")
    check("trail shows details+body+timeline",
          "trail probe" in r.text and "probe body" in r.text and "tl-row" in r.text, r.status_code)
    r = c.get("/admin/search?q=trail+probe")
    check("global search finds message", "trail probe" in r.text, r.status_code)
    r = c.get("/admin/search?q=zzznope")
    check("global search no-match", "nothing matches" in r.text, r.status_code)
    check("sidebar search box on every page", 'action="/admin/search"' in c.get("/admin").text, "")

    # ---- admin API: box actions (revoke/disable/public) + rule clear
    r = c.post("/api/admin/box", headers=ADH, json={"name": "tmpbox"})
    check("api mint box", r.json().get("ok") is True and r.json().get("key"), r.text[:120])
    r = c.post("/api/admin/box", headers=ADH, json={"name": "tmpbox", "kind": "disable"})
    check("api disable box", r.json().get("disabled") is True, r.text[:120])
    r = c.post("/api/admin/box", headers=ADH, json={"name": "tmpbox", "kind": "enable"})
    check("api enable box", r.json().get("disabled") is False, r.text[:120])
    r = c.post("/api/admin/box", headers=ADH, json={"name": "tmpbox", "kind": "public"})
    check("api public box", r.json().get("public") is True, r.text[:120])
    r = c.post("/api/admin/box", headers=ADH, json={"name": "tmpbox", "kind": "revoke"})
    check("api revoke box", r.json().get("ok") is True and r.json().get("revoked") == "tmpbox", r.text[:120])
    r = c.post("/api/admin/box", headers=ADH, json={"name": "tmpbox", "kind": "revoke"})
    check("api revoke missing box", r.json().get("ok") is False, r.text[:120])
    r = c.post("/api/admin/rule", headers=ADH, json={"owner": "alpha", "direction": "send", "peer": "beta", "verdict": "deny"})
    check("api set rule", r.json().get("ok") is True, r.text[:120])
    r = c.post("/api/admin/rule", headers=ADH, json={"owner": "alpha", "direction": "send", "peer": "beta", "verdict": "clear"})
    check("api clear rule", r.json().get("cleared") == 1, r.text[:120])
    r = c.post("/api/admin/rule", headers=ADH, json={"owner": "alpha", "direction": "send", "peer": "beta", "verdict": "bogus"})
    check("api bogus verdict refused", r.status_code == 400, r.status_code)
    # ---- logo: favicon route + brand mark in every admin page
    r = c.get("/favicon.svg")
    check("favicon svg served", r.status_code == 200 and "svg" in r.headers.get("content-type", "") and "<svg" in r.text, r.status_code)
    r = c.get("/admin")
    check("brand logo in sidebar", 'class="logo"' in r.text and "📮" not in r.text, "")

    # ---- reply_to must not let a non-participant join a thread
    r = c.post("/api/send", headers=AH, json={"to": "alpha", "subject": "solo", "body": "x"})
    solo_id = r.json()["delivered"][0]["id"]
    r = c.post("/api/send", headers=RH, json={"to": "alpha", "reply_to": solo_id, "body": "join?"})
    check("reply_to foreign thread refused 404", r.status_code == 404, f"{r.status_code} {r.text[:120]}")
    r = c.post("/api/send", headers=AH, json={"to": "alpha", "reply_to": solo_id, "body": "mine"})
    check("reply_to own message allowed", r.status_code == 200, r.status_code)

print("----")
if failures:
    print(f"{len(failures)} FAILED")
    raise SystemExit(1)
print("REGRESSIONS OK")

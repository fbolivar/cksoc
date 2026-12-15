#!/usr/bin/env python3
"""HexWatch -> SonicWall: bloqueo/desbloqueo SEGURO de IPs.
Uso:  block_ip.py block <ip> [motivo] | unblock <ip> | list | prune <dias>

Diseño seguro:
- Solo toca su propio grupo 'HexWatch-Blocked-IPs' (endpoint POR-GRUPO) y objetos HXW-Block-*.
- DIFIERE la accion si otro admin tiene el config-mode (read-only); nunca usa la coleccion.
- 2026-12-01: timeout largo en escrituras + manejo de timeout (no crashea, reintenta);
  comentario con fecha (YYYY-MM-DD) para poder PODAR por antiguedad; comando 'prune <dias>'.
"""
import sys, os, json, urllib.request, urllib.error, ssl, base64, time, re, datetime

_raw = os.environ.get("SONICWALL_API_URL", "https://192.168.20.1/api/sonicos").rstrip("/")
BASE = _raw if _raw.endswith("/api/sonicos") else _raw + "/api/sonicos"
USER = os.environ.get("SONICWALL_USER", "admin")
PASS = os.environ.get("SONICWALL_PASS", "")
GROUP = "HexWatch-Blocked-IPs"
NETS_GROUP = "HexWatch-Blocked-Nets"  # grupo de redes /CIDR bloqueadas (solo lectura aqui)
SEED = "HexWatch-Block-Seed"
CTX = ssl.create_default_context(); CTX.check_hostname=False; CTX.verify_mode=ssl.CERT_NONE
_bearer = None

def call(method, path, body=None, auth=False, timeout=25):
    """Devuelve (status, data). status=None en error de red/timeout (no crashea)."""
    global _bearer
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{USER}:{PASS}".encode()).decode())
    elif _bearer:
        req.add_header("Authorization", "Bearer " + _bearer)
    try:
        r = urllib.request.urlopen(req, context=CTX, timeout=timeout)
        raw = r.read().decode()
        return r.status, (json.loads(raw) if raw.strip().startswith(("{","[")) else raw)
    except urllib.error.HTTPError as e:
        try: return e.code, e.read().decode()
        except Exception: return e.code, ""
    except Exception as e:  # timeout, URLError, socket... NO crashea
        return None, {"error": "network/timeout", "detail": str(e)[:140]}

def login():
    global _bearer
    st, r = call("POST", "/auth", auth=True, timeout=20)
    try: _bearer = r["status"]["info"][0].get("bearer_token")
    except Exception: _bearer = None

def cfg():
    st, r = call("POST", "/config-mode", timeout=20)
    try: return r["status"]["info"][0].get("read_only", "No")
    except Exception: return "No"

def commit(): return call("POST", "/config/pending", timeout=90)
def _commit_ok(r): return isinstance(r, dict) and r.get("status", {}).get("success", False)
def commit_confirm(retries=3, delay=2.0):
    st, r = commit()
    if _commit_ok(r): return True, r
    tries = 0
    while tries < retries:
        if cfg() == "Yes":
            return False, {"deferred": True, "detail": r}
        time.sleep(delay); login()
        st, r = commit()
        if _commit_ok(r): return True, r
        tries += 1
    return False, r

def get_group_members(group=GROUP):
    st, d = call("GET", "/address-groups/ipv4/name/" + group, timeout=30)
    try:
        return [m["name"] for m in d["address_groups"][0]["ipv4"].get("address_object", {}).get("ipv4", [])]
    except Exception:
        return []

def set_group(names):
    payload = {"address_groups":[{"ipv4":{"name":GROUP,"address_object":{"ipv4":[{"name":n} for n in sorted(set(names))]}}}]}
    return call("PUT", "/address-groups/ipv4/name/" + GROUP, payload, timeout=90)  # PUT grande: timeout amplio

def block(ip, reason=""):
    name = f"HXW-Block-{ip}"
    today = datetime.date.today().isoformat()
    comment = (today + " " + reason)[:120]
    last = None
    for _ in range(3):
        login()
        if cfg() == "Yes":
            print(json.dumps({"action":"block","ip":ip,"ok":False,"deferred":True,"reason":"otro admin tiene el config-mode; bloqueo diferido"})); return
        call("POST", "/address-objects/ipv4", {"address_objects":[{"ipv4":{"name":name,"zone":"WAN","host":{"ip":ip},"comment":comment}}]}, timeout=40)
        members = get_group_members()
        if not members:
            last = {"error":"lectura del grupo vacia (sesion preempida)"}; time.sleep(1.5); continue
        if name not in members: members.append(name)
        st, sg = set_group(members)
        if st is None:  # timeout del PUT -> reintenta (no crashea)
            last = sg; time.sleep(2.0); continue
        ok, r = commit_confirm(); last = r
        if ok:
            print(json.dumps({"action":"block","ip":ip,"ok":True,"detail":r})); return
        if isinstance(r, dict) and r.get("deferred"):
            print(json.dumps({"action":"block","ip":ip,"ok":False,"deferred":True,"reason":"config-mode tomado por otro admin durante el commit; diferido"})); return
        time.sleep(1.5)
    print(json.dumps({"action":"block","ip":ip,"ok":False,"detail":last}))

def unblock(ip):
    name = f"HXW-Block-{ip}"
    last = None
    for _ in range(3):
        login()
        if cfg() == "Yes":
            print(json.dumps({"action":"unblock","ip":ip,"ok":False,"deferred":True,"reason":"otro admin tiene el config-mode; desbloqueo diferido"})); return
        current = get_group_members()
        if not current:
            last = {"error":"lectura del grupo vacia (sesion preempida)"}; time.sleep(1.5); continue
        members = [m for m in current if m != name]
        if not members: members = [SEED]
        st, sg = set_group(members)
        if st is None: last = sg; time.sleep(2.0); continue
        call("DELETE", "/address-objects/ipv4", {"address_objects":[{"ipv4":{"name":name}}]}, timeout=40)
        ok, r = commit_confirm(); last = r
        if ok:
            print(json.dumps({"action":"unblock","ip":ip,"ok":True,"detail":r})); return
        time.sleep(1.5)
    print(json.dumps({"action":"unblock","ip":ip,"ok":False,"detail":last}))

def prune(days):
    """Poda objetos HXW-Block-* cuyo comentario (YYYY-MM-DD ...) sea mas viejo que <dias>.
    Objetos sin fecha en el comentario NO se tocan (seguro)."""
    try: days = int(days)
    except Exception: print(json.dumps({"prune":False,"error":"dias invalido"})); return
    login()
    st, d = call("GET", "/address-objects/ipv4", timeout=60)
    objs = d.get("address_objects", []) if isinstance(d, dict) else []
    cutoff = datetime.date.today() - datetime.timedelta(days=days)
    stale = []
    for o in objs:
        v = o.get("ipv4", {}); nm = v.get("name", "")
        if not nm.startswith("HXW-Block-"): continue
        m = re.match(r'(\d{4}-\d{2}-\d{2})', v.get("comment", "") or "")
        if not m: continue
        try:
            if datetime.date.fromisoformat(m.group(1)) < cutoff: stale.append(nm)
        except Exception: pass
    if not stale:
        print(json.dumps({"prune":True,"removed":0,"note":f"nada con fecha < {days}d (los sin fecha no se tocan)"})); return
    if cfg() == "Yes":
        print(json.dumps({"prune":False,"deferred":True,"candidatos":len(stale)})); return
    members = [m for m in get_group_members() if m not in stale]
    if not members: members = [SEED]
    st, sg = set_group(members)
    if st is None: print(json.dumps({"prune":False,"error":"timeout en PUT del grupo","candidatos":len(stale)})); return
    for nm in stale: call("DELETE", "/address-objects/ipv4", {"address_objects":[{"ipv4":{"name":nm}}]}, timeout=40)
    ok, r = commit_confirm()
    print(json.dumps({"prune":ok,"removed":len(stale),"ips":[s.replace("HXW-Block-","") for s in stale][:25]}))

def netlist():
    """Redes /CIDR bloqueadas (miembros del grupo de redes). Solo lectura.
    El CIDR se deriva del nombre: HXW-Block-net-205.210.31.0-24 -> 205.210.31.0/24."""
    names = []
    for _ in range(2):
        login(); names = get_group_members(NETS_GROUP)
        if names: break
        time.sleep(1)
    out = []
    for n in names:
        m = re.match(r"^HXW-Block-net-(\d+\.\d+\.\d+\.\d+)-(\d+)$", str(n))
        if m: out.append(m.group(1) + "/" + m.group(2))
    print(json.dumps({"nets": out}))


def lst():
    m = []
    for _ in range(2):
        login(); m = get_group_members()
        if m: break
        time.sleep(1)
    print(json.dumps({"blocked": [x for x in m if x != SEED]}))

if __name__ == "__main__":
    if len(sys.argv) < 2: print(__doc__); sys.exit(1)
    a = sys.argv[1]
    if not PASS: print(json.dumps({"ok": False, "error": "Falta SONICWALL_PASS en el entorno"})); sys.exit(2)
    if a == "block" and len(sys.argv) >= 3: block(sys.argv[2], sys.argv[3] if len(sys.argv)>3 else "")
    elif a == "unblock" and len(sys.argv) >= 3: unblock(sys.argv[2])
    elif a == "prune" and len(sys.argv) >= 3: prune(sys.argv[2])
    elif a == "list": lst()
    elif a == "netlist": netlist()
    else: print(__doc__); sys.exit(1)

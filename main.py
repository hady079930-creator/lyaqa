"""لياقة - FastAPI. محلياً: SQLite. على الاستضافة: PostgreSQL عبر المتغير DATABASE_URL."""
import hashlib, hmac, json, os, re, secrets, sqlite3, time
from datetime import datetime, timedelta, timezone
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

HERE = os.path.dirname(os.path.abspath(__file__))
URL = os.environ.get("DATABASE_URL", "").replace("postgres://", "postgresql://", 1)
SQLITE = os.environ.get("LYAQA_DB", os.path.join(HERE, "lyaqa.db"))
INDEX = os.path.join(HERE, "static", "index.html")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL,
  salt BLOB NOT NULL, pw_hash BLOB NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS profiles(
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  track TEXT, sex TEXT, age INTEGER, height_cm REAL, weight_kg REAL, target_kg REAL,
  duration INTEGER, unit TEXT, activity TEXT, train_days INTEGER,
  diet TEXT, plateau TEXT, health TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS plans(
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  start_date TEXT, plan_key TEXT, total_days INTEGER, message TEXT, plan_json TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS weights(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  day TEXT NOT NULL, kg REAL NOT NULL);
CREATE TABLE IF NOT EXISTS logs(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  day TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('eat','burn')),
  label TEXT, minutes INTEGER, kcal INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_weights ON weights(user_id, day);
CREATE INDEX IF NOT EXISTS ix_logs ON logs(user_id, day);
"""

class DB:
    """غلاف صغير يجعل SQLite وPostgreSQL يعملان بنفس الكود."""
    def __init__(self):
        self.pg = bool(URL)
        if self.pg:
            import psycopg
            from psycopg.rows import dict_row
            self.c = psycopg.connect(URL, row_factory=dict_row)
        else:
            self.c = sqlite3.connect(SQLITE); self.c.row_factory = sqlite3.Row
            self.c.execute("PRAGMA foreign_keys=ON")
    def execute(self, sql, p=()):
        return self.c.execute(sql.replace("?", "%s") if self.pg else sql, p)
    def commit(self): self.c.commit()
    def rollback(self): self.c.rollback()
    def close(self): self.c.close()

def get_db():
    db = DB()
    try:
        yield db; db.commit()
    except Exception:
        db.rollback(); raise
    finally:
        db.close()

def init_db():
    s = SCHEMA
    if URL: s = re.sub(r"(?<!\w)id INTEGER PRIMARY KEY", "id SERIAL PRIMARY KEY", s).replace("BLOB", "BYTEA")
    db = DB()
    for st in s.split(";"):
        if st.strip(): db.execute(st)
    db.commit(); db.close()

KEYS = [("track", "track"), ("sex", "sex"), ("age", "age"), ("height", "height_cm"), ("weight", "weight_kg"),
        ("target", "target_kg"), ("dur", "duration"), ("unit", "unit"), ("activity", "activity"),
        ("days", "train_days"), ("diet", "diet"), ("plateau", "plateau"), ("health", "health")]
NUMS = {"age": (14, 80), "height": (120, 220), "weight": (35, 250), "target": (20, 250), "dur": (1, 730), "days": (0, 7)}
INTS = {"age", "dur", "days"}
ENUMS = {"track": {"general", "athlete"}, "sex": {"male", "female"}, "unit": {"weeks", "days"},
         "activity": {"sedentary", "light", "moderate", "high", "athlete"},
         "diet": {"simple", "protein", "veg", "any"}, "plateau": {"yes", "no"}}
DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
FAILS = {}

def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def num(v, lo, hi):
    try: x = float(v)
    except (TypeError, ValueError): return None
    return x if lo <= x <= hi else None
def hash_pw(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)
def th(token): return hashlib.sha256(token.encode()).hexdigest()
def upsert(table, key, cols):
    return (f"INSERT INTO {table}({key},{','.join(cols)}) VALUES(?{',?' * len(cols)}) ON CONFLICT({key}) DO UPDATE SET "
            + ",".join(f"{c}=excluded.{c}" for c in cols))

app = FastAPI(title="Lyaqa API")
init_db()

def user_id(authorization: str = Header(default=""), db=Depends(get_db)):
    token = authorization.removeprefix("Bearer ").strip()
    r = db.execute("SELECT user_id FROM sessions WHERE token_hash=? AND expires_at>?", (th(token), now())).fetchone() if token else None
    if not r: raise HTTPException(401, "سجّل الدخول من جديد")
    return r["user_id"]

class Cred(BaseModel):
    email: str
    password: str

class SyncIn(BaseModel):
    profile: dict = {}
    data: dict = {}

def new_session(db, uid):
    t = secrets.token_urlsafe(32)
    db.execute("DELETE FROM sessions WHERE expires_at<?", (now(),))
    db.execute("INSERT INTO sessions VALUES(?,?,?)", (th(t), uid, (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(timespec="seconds")))
    return t

@app.get("/healthz")
def healthz(): return {"ok": True}

@app.post("/api/register")
def register(c: Cred, db=Depends(get_db)):
    email = c.email.strip().lower()
    if not EMAIL.match(email): raise HTTPException(400, "البريد غير صحيح")
    if len(c.password) < 8 or len(c.password) > 200: raise HTTPException(400, "كلمة المرور يجب أن تكون 8 أحرف فأكثر")
    if db.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone(): raise HTTPException(409, "هذا البريد مسجّل مسبقاً")
    salt = os.urandom(16)
    uid = db.execute("INSERT INTO users(email,salt,pw_hash,created_at) VALUES(?,?,?,?) RETURNING id",
                     (email, salt, hash_pw(c.password, salt), now())).fetchone()["id"]
    return {"token": new_session(db, uid), "email": email}

@app.post("/api/login")
def login(c: Cred, db=Depends(get_db)):
    email = c.email.strip().lower()
    t = time.time(); FAILS[email] = [x for x in FAILS.get(email, []) if t - x < 600]
    if len(FAILS[email]) >= 8: raise HTTPException(429, "محاولات كثيرة، انتظر 10 دقائق ثم أعد المحاولة")
    u = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not (u and hmac.compare_digest(bytes(u["pw_hash"]), hash_pw(c.password, bytes(u["salt"])))):
        FAILS[email].append(t); raise HTTPException(401, "البريد أو كلمة المرور غير صحيحة")
    FAILS.pop(email, None)
    return {"token": new_session(db, u["id"]), "email": email}

@app.post("/api/logout")
def logout(authorization: str = Header(default=""), db=Depends(get_db)):
    db.execute("DELETE FROM sessions WHERE token_hash=?", (th(authorization.removeprefix("Bearer ").strip()),))
    return {"ok": True}

@app.delete("/api/account")
def delete_account(uid=Depends(user_id), db=Depends(get_db)):
    db.execute("DELETE FROM users WHERE id=?", (uid,))  # يحذف كل بياناته (CASCADE)
    return {"ok": True}

@app.get("/api/sync")
def get_sync(uid=Depends(user_id), db=Depends(get_db)):
    r = db.execute("SELECT * FROM profiles WHERE user_id=?", (uid,)).fetchone()
    profile = {k: r[col] for k, col in KEYS} if r else {}
    data = {}
    p = db.execute("SELECT * FROM plans WHERE user_id=?", (uid,)).fetchone()
    if p:
        data.update(start=p["start_date"], key=p["plan_key"], n=p["total_days"], plan=json.loads(p["plan_json"] or "null"))
        if p["message"]: data["msg"] = p["message"]
    data["weights"] = [{"d": w["day"], "w": w["kg"]} for w in db.execute("SELECT day,kg FROM weights WHERE user_id=? ORDER BY day,id", (uid,))]
    eaten, burn = {}, {}
    for l in db.execute("SELECT day,kind,label,minutes,kcal FROM logs WHERE user_id=? ORDER BY id", (uid,)):
        if l["kind"] == "eat": eaten[l["day"]] = l["kcal"]
        else: burn.setdefault(l["day"], []).append([l["label"], l["minutes"], l["kcal"]])
    data["eaten"], data["burn"] = eaten, burn
    return {"profile": profile, "data": data}

@app.put("/api/sync")
def put_sync(b: SyncIn, uid=Depends(user_id), db=Depends(get_db)):
    vals = []
    for k, _ in KEYS:
        v = b.profile.get(k)
        if k in NUMS:
            v = num(v, *NUMS[k])
            if v is not None and k in INTS: v = int(v)
        elif k in ENUMS: v = v if v in ENUMS[k] else None
        else: v = str(v)[:500] if v else None
        vals.append(v)
    db.execute(upsert("profiles", "user_id", [c for _, c in KEYS] + ["updated_at"]), (uid, *vals, now()))
    d = b.data
    plan = json.dumps(d.get("plan"), ensure_ascii=False)
    if len(plan) > 300_000: raise HTTPException(413, "الخطة كبيرة جداً")
    n = d.get("n") if isinstance(d.get("n"), int) and 0 <= d.get("n") <= 1000 else None
    db.execute(upsert("plans", "user_id", ["start_date", "plan_key", "total_days", "message", "plan_json", "updated_at"]),
               (uid, str(d.get("start") or "")[:10], str(d.get("key") or "")[:100], n, str(d.get("msg") or "")[:500] or None, plan, now()))
    db.execute("DELETE FROM weights WHERE user_id=?", (uid,))
    for w in (d.get("weights") or [])[:1000]:
        day, kg = str(w.get("d", "")), num(w.get("w"), 35, 250)
        if DAY.match(day) and kg: db.execute("INSERT INTO weights(user_id,day,kg) VALUES(?,?,?)", (uid, day, kg))
    db.execute("DELETE FROM logs WHERE user_id=?", (uid,))
    for day, kcal in (d.get("eaten") or {}).items():
        k = num(kcal, 0, 20000)
        if DAY.match(day) and k is not None: db.execute("INSERT INTO logs(user_id,day,kind,kcal) VALUES(?,?,'eat',?)", (uid, day, int(k)))
    cnt = 0
    for day, items in (d.get("burn") or {}).items():
        for it in items:
            if cnt >= 5000 or not DAY.match(day) or len(it) < 3: continue
            m, k = num(it[1], 0, 1440), num(it[2], 0, 10000)
            if k is not None:
                db.execute("INSERT INTO logs(user_id,day,kind,label,minutes,kcal) VALUES(?,?,'burn',?,?,?)", (uid, day, str(it[0])[:80], int(m or 0), int(k))); cnt += 1
    return {"ok": True}

@app.get("/")
def home(): return FileResponse(INDEX)

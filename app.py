"""Carsthetix V1: small, dependency-free server-backed booking app."""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
from datetime import date, datetime, time, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DB_PATH = Path(os.environ.get("CARSTHETIX_DB", ROOT / "carsthetix.sqlite3"))
HOST = os.environ.get("CARSTHETIX_HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8000"))
COOKIE_SECURE = os.environ.get("CARSTHETIX_SECURE_COOKIES", "").lower() in ("1", "true", "yes")
LOCK = threading.Lock()
SERVICE_TZ = ZoneInfo("Asia/Kolkata")


def connect():
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def init_db():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, phone TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'customer', status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS cars(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), registration TEXT NOT NULL, make TEXT NOT NULL, model TEXT NOT NULL, color TEXT NOT NULL DEFAULT '', vehicle_type TEXT NOT NULL DEFAULT 'Sedan', notes TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(user_id, registration));
        CREATE TABLE IF NOT EXISTS plans(id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', credits INTEGER NOT NULL, price_paise INTEGER NOT NULL, validity_days INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS memberships(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), plan_id INTEGER NOT NULL REFERENCES plans(id), status TEXT NOT NULL, credits_remaining INTEGER NOT NULL, starts_on TEXT, expires_on TEXT, payment_method TEXT NOT NULL DEFAULT 'UPI', payment_reference TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), membership_id INTEGER REFERENCES memberships(id), delta INTEGER NOT NULL, reason TEXT NOT NULL, actor_id INTEGER REFERENCES users(id), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor_id INTEGER REFERENCES users(id), action TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS teams(id INTEGER PRIMARY KEY, name TEXT NOT NULL, area TEXT NOT NULL DEFAULT 'Gurgaon', active INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS bookings(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), car_id INTEGER NOT NULL REFERENCES cars(id), team_id INTEGER NOT NULL REFERENCES teams(id), membership_id INTEGER NOT NULL REFERENCES memberships(id), starts_at TEXT NOT NULL, service_minutes INTEGER NOT NULL, transit_minutes INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'confirmed', car_snapshot TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS blocks(id INTEGER PRIMARY KEY, starts_at TEXT NOT NULL, ends_at TEXT NOT NULL, label TEXT NOT NULL, team_id INTEGER REFERENCES teams(id));
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        block_columns = {row["name"] for row in db.execute("PRAGMA table_info(blocks)")}; db.execute("ALTER TABLE blocks ADD COLUMN team_id INTEGER REFERENCES teams(id)") if "team_id" not in block_columns else None; defaults = {"area":"Gurgaon", "service_minutes":"60", "transit_minutes":"60", "open_time":"08:00", "close_time":"18:00", "open_days":"1,2,3,4,5,6", "notice_hours":"4", "advance_days":"30"}
        for key, value in defaults.items(): db.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (key,value))
        db.execute("INSERT OR IGNORE INTO teams(id,name,area) VALUES(1,'Team A','Gurgaon')")
        if not db.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone():
            password = os.environ.get("CARSTHETIX_ADMIN_PASSWORD") or secrets.token_urlsafe(14)
            db.execute("INSERT INTO users(name,email,phone,password_hash,role) VALUES(?,?,?,?, 'admin')", ("Operator", os.environ.get("CARSTHETIX_ADMIN_EMAIL","admin@carsthetix.local").lower(), "", hash_password(password)))
            print("\nCarsthetix admin login: admin@carsthetix.local" if not os.environ.get("CARSTHETIX_ADMIN_EMAIL") else "\nCarsthetix admin login: " + os.environ["CARSTHETIX_ADMIN_EMAIL"])
            print("Admin password (save it now): " + password + "\n")


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 240000)
    return salt.hex() + ":" + digest.hex()


def valid_password(password, stored):
    try:
        salt, digest = stored.split(":")
        return hmac.compare_digest(hash_password(password, bytes.fromhex(salt)).split(":")[1], digest)
    except Exception: return False


def as_dict(row): return dict(row) if row else None


def local_now(): return datetime.now(SERVICE_TZ).replace(tzinfo=None)


def local_today(): return local_now().date()


def audit(db, actor_id, action, detail):
    db.execute("INSERT INTO audit(actor_id,action,detail) VALUES(?,?,?)", (actor_id, action, json.dumps(detail, ensure_ascii=False)))


class APIError(Exception):
    def __init__(self, message, status=400): self.message, self.status = message, status


class Handler(BaseHTTPRequestHandler):
    server_version = "Carsthetix/1.0"

    def log_message(self, *_): pass

    def json_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 100000: raise APIError("Request too large", 413)
        try: return json.loads(self.rfile.read(length) or b"{}")
        except Exception: raise APIError("Invalid JSON")

    def send_json(self, payload, status=200):
        raw = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw))); self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff"); self.end_headers(); self.wfile.write(raw)

    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith("/api/"):
            try: self.route_get(path)
            except APIError as e: self.send_json({"error":e.message}, e.status)
            except (ValueError, TypeError, OverflowError): self.send_json({"error":"Invalid request values"}, 400)
            except Exception as e: print("API error:", repr(e)); self.send_json({"error":"Server error"}, 500)
        else:
            target = STATIC / (path.lstrip("/") or "index.html")
            if not target.is_file() or STATIC.resolve() not in target.resolve().parents: self.send_error(404); return
            content = target.read_bytes(); self.send_response(200)
            mime = "text/html; charset=utf-8" if target.suffix == ".html" else "application/javascript" if target.suffix == ".js" else "text/css" if target.suffix == ".css" else "application/manifest+json" if target.suffix == ".webmanifest" else "application/octet-stream"
            self.send_header("Content-Type", mime); self.send_header("Content-Length", str(len(content)))
            if target.name == "sw.js": self.send_header("Service-Worker-Allowed", "/")
            self.end_headers(); self.wfile.write(content)

    def do_POST(self):
        try: self.route_post(urlparse(self.path).path, self.json_body())
        except APIError as e: self.send_json({"error":e.message}, e.status)
        except (ValueError, TypeError, OverflowError): self.send_json({"error":"Invalid request values"}, 400)
        except Exception as e: print("API error:", repr(e)); self.send_json({"error":"Server error"}, 500)

    def user(self, admin=False):
        token = self.headers.get("Cookie", "").split("ct_session=",1)[-1].split(";",1)[0] if "ct_session=" in self.headers.get("Cookie","") else ""
        if not token: raise APIError("Please log in", 401)
        with connect() as db:
            row = db.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires_at>?", (token,datetime.utcnow().isoformat())).fetchone()
        if not row or row["status"] != "active": raise APIError("Please log in", 401)
        if admin and row["role"] != "admin": raise APIError("Admin access required", 403)
        return as_dict(row)

    def route_get(self, path):
        if path == "/api/me":
            try: user=self.user()
            except APIError as e:
                if e.status==401: self.send_json({"user":None}); return
                raise
            self.send_json({"user":{k:user[k] for k in ("id","name","email","phone","role")}}); return
        if path == "/api/plans":
            with connect() as db:
                rows=db.execute("SELECT id,name,description,credits,price_paise,validity_days FROM plans WHERE active=1 ORDER BY price_paise").fetchall()
                settings={r["key"]:r["value"] for r in db.execute("SELECT * FROM settings")}
            self.send_json({"plans":[as_dict(r) for r in rows],"settings":settings}); return
        user=self.user()
        if path == "/api/export":
            with connect() as db:
                profile=db.execute("SELECT id,name,email,phone,status,created_at FROM users WHERE id=?",(user["id"],)).fetchone()
                cars=db.execute("SELECT id,registration,make,model,color,vehicle_type,notes,active,created_at FROM cars WHERE user_id=?",(user["id"],)).fetchall()
                memberships=db.execute("SELECT m.id,m.status,m.credits_remaining,m.starts_on,m.expires_on,m.payment_method,m.created_at,p.name plan_name,p.credits plan_credits,p.price_paise FROM memberships m JOIN plans p ON p.id=m.plan_id WHERE m.user_id=?",(user["id"],)).fetchall()
                bookings=db.execute("SELECT id,starts_at,status,service_minutes,transit_minutes,car_snapshot,created_at FROM bookings WHERE user_id=? ORDER BY starts_at DESC",(user["id"],)).fetchall()
            self.send_json({"profile":as_dict(profile),"cars":[as_dict(x) for x in cars],"memberships":[as_dict(x) for x in memberships],"bookings":[as_dict(x) for x in bookings]}); return
        if path == "/api/customer":
            with connect() as db:
                cars=db.execute("SELECT * FROM cars WHERE user_id=? AND active=1 ORDER BY id DESC",(user["id"],)).fetchall()
                memberships=db.execute("SELECT m.*,p.name plan_name,p.credits plan_credits FROM memberships m JOIN plans p ON p.id=m.plan_id WHERE m.user_id=? ORDER BY m.id DESC",(user["id"],)).fetchall()
                bookings=db.execute("SELECT b.*,c.registration,c.make,c.model,t.name team_name,CASE WHEN b.starts_at>=? THEN 1 ELSE 0 END customer_can_change FROM bookings b JOIN cars c ON c.id=b.car_id JOIN teams t ON t.id=b.team_id WHERE b.user_id=? ORDER BY b.starts_at DESC",((local_now()+timedelta(hours=4)).isoformat(),user["id"])).fetchall()
            self.send_json({"cars":[as_dict(x) for x in cars],"memberships":[as_dict(x) for x in memberships],"bookings":[as_dict(x) for x in bookings]}); return
        if path == "/api/admin":
            self.user(admin=True)
            with connect() as db:
                customers=db.execute("SELECT id,name,email,phone,status,created_at FROM users WHERE role='customer' ORDER BY id DESC").fetchall()
                plans=db.execute("SELECT * FROM plans ORDER BY id DESC").fetchall()
                memberships=db.execute("SELECT m.*,u.name customer_name,u.email,p.name plan_name,p.credits plan_credits FROM memberships m JOIN users u ON u.id=m.user_id JOIN plans p ON p.id=m.plan_id ORDER BY m.id DESC").fetchall()
                bookings=db.execute("SELECT b.*,u.name customer_name,u.phone,c.registration,c.make,c.model,t.name team_name FROM bookings b JOIN users u ON u.id=b.user_id JOIN cars c ON c.id=b.car_id JOIN teams t ON t.id=b.team_id ORDER BY b.starts_at DESC").fetchall()
                teams=db.execute("SELECT * FROM teams ORDER BY id").fetchall(); blocks=db.execute("SELECT * FROM blocks ORDER BY starts_at").fetchall()
                settings={r["key"]:r["value"] for r in db.execute("SELECT * FROM settings")}; ledger=db.execute("SELECT l.*,u.name customer_name FROM ledger l JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 12").fetchall()
                events=db.execute("SELECT a.*,u.name actor_name FROM audit a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT 100").fetchall()
            self.send_json({"customers":[as_dict(x) for x in customers],"plans":[as_dict(x) for x in plans],"memberships":[as_dict(x) for x in memberships],"bookings":[as_dict(x) for x in bookings],"teams":[as_dict(x) for x in teams],"blocks":[as_dict(x) for x in blocks],"settings":settings,"ledger":[as_dict(x) for x in ledger],"audit":[as_dict(x) for x in events]}); return
        if path == "/api/availability":
            day=self.headers.get("X-Date", "")
            try: target=date.fromisoformat(day)
            except Exception: raise APIError("Choose a valid date")
            if user["role"] != "admin" and target < local_today(): raise APIError("Choose a future date")
            exclude_id=0
            try: requested_exclude=int(self.headers.get("X-Exclude-Booking-ID", "0"))
            except ValueError: requested_exclude=0
            with connect() as db:
                if requested_exclude:
                    owned=db.execute("SELECT id FROM bookings WHERE id=? AND status='confirmed' AND (user_id=? OR ?='admin')",(requested_exclude,user["id"],user["role"])).fetchone()
                    if owned: exclude_id=requested_exclude
                settings={r["key"]:r["value"] for r in db.execute("SELECT * FROM settings")}; teams=db.execute("SELECT * FROM teams WHERE active=1").fetchall(); bookings=db.execute("SELECT * FROM bookings WHERE status IN ('confirmed','completed') AND starts_at LIKE ? AND id<>?",(day+"%",exclude_id)).fetchall(); blocks=db.execute("SELECT * FROM blocks WHERE starts_at < ? AND ends_at > ?",(day+"T23:59:59",day+"T00:00:00")).fetchall()
            slots=[]; open_days=set(map(int,settings["open_days"].split(","))); start_h,start_m=map(int,settings["open_time"].split(":")); end_h,end_m=map(int,settings["close_time"].split(":")); service=int(settings["service_minutes"]); transit=int(settings["transit_minutes"]); now=local_now()+timedelta(hours=int(settings["notice_hours"])); maxday=local_today()+timedelta(days=int(settings["advance_days"]))
            if target.weekday() in open_days and local_today() <= target <= maxday:
                op=datetime.combine(target,time(start_h,start_m)); close=datetime.combine(target,time(end_h,end_m)); cursor=op
                while cursor+timedelta(minutes=service)<=close:
                    end=cursor+timedelta(minutes=service+transit); available=target>local_today() or cursor>=now
                    available=available and not any(b["team_id"] is None and cursor < datetime.fromisoformat(b["ends_at"]) and end > datetime.fromisoformat(b["starts_at"]) for b in blocks)
                    available=available and any(not any(cursor < datetime.fromisoformat(b["ends_at"]) and end > datetime.fromisoformat(b["starts_at"]) for b in blocks if b["team_id"]==t["id"]) and not any(cursor < datetime.fromisoformat(b["starts_at"])+timedelta(minutes=b["service_minutes"]+b["transit_minutes"]) and end > datetime.fromisoformat(b["starts_at"]) for b in bookings if b["team_id"]==t["id"]) for t in teams)
                    if available: slots.append(cursor.isoformat(timespec="minutes"))
                    cursor+=timedelta(minutes=30)
            self.send_json({"slots":slots,"service_minutes":service,"transit_minutes":transit}); return
        raise APIError("Not found",404)

    def route_post(self, path, data):
        if path == "/api/register":
            name=str(data.get("name","")).strip(); email=str(data.get("email","")).strip().lower(); phone=str(data.get("phone","")).strip(); password=str(data.get("password",""))
            if not name or "@" not in email or len(phone)<6 or len(password)<10: raise APIError("Enter your name, a valid email, phone, and a password of at least 10 characters")
            try:
                with connect() as db: cur=db.execute("INSERT INTO users(name,email,phone,password_hash) VALUES(?,?,?,?)",(name,email,phone,hash_password(password))); uid=cur.lastrowid
            except sqlite3.IntegrityError: raise APIError("An account with that email already exists")
            self.login_session(uid); return
        if path == "/api/login":
            email=str(data.get("email","")).strip().lower(); password=str(data.get("password",""))
            with connect() as db: user=db.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
            if not user or not valid_password(password,user["password_hash"]): raise APIError("Email or password is incorrect",401)
            if user["status"]!="active": raise APIError("This account is inactive",403)
            self.login_session(user["id"]); return
        if path == "/api/logout":
            token=self.cookie_token()
            with connect() as db: db.execute("DELETE FROM sessions WHERE token=?",(token,))
            secure="; Secure" if COOKIE_SECURE else ""
            self.send_header("Set-Cookie","ct_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"+secure); self.send_json({"ok":True}); return
        user=self.user()
        if path == "/api/cars":
            registration="".join(str(data.get("registration","")).upper().split())
            if len(registration)<5 or len(registration)>15: raise APIError("Enter a valid registration number")
            with connect() as db:
                try: db.execute("INSERT INTO cars(user_id,registration,make,model,color,vehicle_type,notes) VALUES(?,?,?,?,?,?,?)",(user["id"],registration,str(data.get("make","")).strip(),str(data.get("model","")).strip(),str(data.get("color","")).strip(),str(data.get("vehicle_type","Sedan")),str(data.get("notes","")).strip()))
                except sqlite3.IntegrityError: raise APIError("That registration is already on your account")
            self.send_json({"ok":True},201); return
        if path == "/api/cars/update":
            car_id=int(data.get("id",0)); action=str(data.get("action","edit"))
            with connect() as db:
                car=db.execute("SELECT * FROM cars WHERE id=? AND user_id=? AND active=1",(car_id,user["id"])).fetchone()
                if not car: raise APIError("Car not found")
                if action=="deactivate":
                    if db.execute("SELECT 1 FROM bookings WHERE car_id=? AND status='confirmed' AND starts_at>? LIMIT 1",(car_id,local_now().isoformat())).fetchone(): raise APIError("This car has an upcoming wash. Cancel it before removing the car.")
                    db.execute("UPDATE cars SET active=0 WHERE id=?",(car_id,))
                else:
                    registration="".join(str(data.get("registration"," ")).upper().split()); make=str(data.get("make","")).strip(); model=str(data.get("model","")).strip()
                    if len(registration)<5 or len(registration)>15 or not make or not model: raise APIError("Enter a valid registration, make and model")
                    try: db.execute("UPDATE cars SET registration=?,make=?,model=?,color=?,vehicle_type=?,notes=? WHERE id=?",(registration,make,model,str(data.get("color","")).strip(),str(data.get("vehicle_type","Sedan")),str(data.get("notes","")).strip(),car_id))
                    except sqlite3.IntegrityError: raise APIError("That registration is already on your account")
            self.send_json({"ok":True}); return
        if path == "/api/password":
            old=str(data.get("old_password","")); new=str(data.get("new_password",""))
            with connect() as db:
                row=db.execute("SELECT password_hash FROM users WHERE id=?",(user["id"],)).fetchone()
                if not valid_password(old,row["password_hash"]): raise APIError("Current password is incorrect",403)
                if len(new)<10: raise APIError("New password must be at least 10 characters")
                db.execute("UPDATE users SET password_hash=? WHERE id=?",(hash_password(new),user["id"]))
                db.execute("DELETE FROM sessions WHERE user_id=? AND token<>?",(user["id"],self.cookie_token()))
            self.send_json({"ok":True}); return
        if path == "/api/profile":
            name=str(data.get("name","")).strip(); phone=str(data.get("phone","")).strip()
            if not name or len(phone)<6: raise APIError("Enter your name and a valid phone number")
            with connect() as db: db.execute("UPDATE users SET name=?,phone=? WHERE id=?",(name,phone,user["id"]))
            self.send_json({"ok":True}); return
        if path == "/api/purchase":
            method=str(data.get("payment_method","UPI")); ref=str(data.get("payment_reference","")).strip(); plan=int(data.get("plan_id",0))
            if method not in ("UPI","Bank transfer","Cash"): raise APIError("Choose an available payment method")
            with connect() as db:
                planrow=db.execute("SELECT * FROM plans WHERE id=? AND active=1",(plan,)).fetchone()
                if not planrow: raise APIError("This plan is unavailable")
                db.execute("INSERT INTO memberships(user_id,plan_id,status,credits_remaining,payment_method,payment_reference) VALUES(?,?,'pending',0,?,?)",(user["id"],plan,method,ref))
            self.send_json({"ok":True,"message":"Payment submitted for operator verification"},201); return
        if path == "/api/bookings":
            try: car_id=int(data.get("car_id",0)); starts=datetime.fromisoformat(str(data.get("starts_at","")))
            except Exception: raise APIError("Choose a valid car and appointment")
            with LOCK, connect() as db:
                db.execute("BEGIN IMMEDIATE")
                settings={r["key"]:r["value"] for r in db.execute("SELECT * FROM settings")}; service=int(settings["service_minutes"]); transit=int(settings["transit_minutes"])
                car=db.execute("SELECT * FROM cars WHERE id=? AND user_id=? AND active=1",(car_id,user["id"])).fetchone()
                if not car: raise APIError("Choose one of your active cars")
                member=db.execute("SELECT * FROM memberships WHERE user_id=? AND status='active' AND credits_remaining>0 AND expires_on>=? ORDER BY expires_on LIMIT 1",(user["id"],local_today().isoformat())).fetchone()
                if not member: raise APIError("You need an active membership with available credits")
                d=starts.date(); opening=set(map(int,settings["open_days"].split(","))); oh,om=map(int,settings["open_time"].split(":")); ch,cm=map(int,settings["close_time"].split(":")); close=datetime.combine(d,time(ch,cm))
                if d.weekday() not in opening or starts<datetime.combine(d,time(oh,om)) or starts+timedelta(minutes=service)>close: raise APIError("This appointment is outside operating hours")
                if starts<local_now()+timedelta(hours=int(settings["notice_hours"])) or d>local_today()+timedelta(days=int(settings["advance_days"])): raise APIError("This appointment is outside the booking window")
                teams=db.execute("SELECT * FROM teams WHERE active=1 ORDER BY id").fetchall(); end=starts+timedelta(minutes=service+transit)
                if db.execute("SELECT 1 FROM blocks WHERE team_id IS NULL AND starts_at < ? AND ends_at > ?",(end.isoformat(),starts.isoformat())).fetchone(): raise APIError("This time is blocked")
                assigned=None
                for team in teams:
                    clash=db.execute("SELECT 1 FROM bookings WHERE team_id=? AND status IN ('confirmed','completed') AND starts_at < ? AND datetime(starts_at, '+' || (service_minutes+transit_minutes) || ' minutes') > ? LIMIT 1",(team["id"],end.isoformat(),starts.isoformat())).fetchone()
                    if not clash and not db.execute("SELECT 1 FROM blocks WHERE team_id=? AND starts_at < ? AND ends_at > ?",(team["id"],end.isoformat(),starts.isoformat())).fetchone(): assigned=team; break
                if not assigned: raise APIError("That appointment was just taken. Choose another time")
                snapshot=json.dumps({"registration":car["registration"],"make":car["make"],"model":car["model"],"color":car["color"],"vehicle_type":car["vehicle_type"]})
                db.execute("INSERT INTO bookings(user_id,car_id,team_id,membership_id,starts_at,service_minutes,transit_minutes,car_snapshot) VALUES(?,?,?,?,?,?,?,?)",(user["id"],car_id,assigned["id"],member["id"],starts.isoformat(timespec="minutes"),service,transit,snapshot))
                db.execute("UPDATE memberships SET credits_remaining=credits_remaining-1 WHERE id=?",(member["id"],)); db.execute("INSERT INTO ledger(user_id,membership_id,delta,reason,actor_id) VALUES(?,?,?,?,?)",(user["id"],member["id"],-1,"Wash booking",user["id"]))
            self.send_json({"ok":True},201); return
        if path == "/api/bookings/update":
            try: bid=int(data.get("booking_id",0)); action=str(data.get("action",""))
            except (TypeError,ValueError): raise APIError("Choose a valid booking")
            with LOCK, connect() as db:
                db.execute("BEGIN IMMEDIATE")
                row=db.execute("SELECT * FROM bookings WHERE id=? AND user_id=?",(bid,user["id"])).fetchone()
                if not row or row["status"]!="confirmed": raise APIError("Confirmed booking not found",404)
                if datetime.fromisoformat(row["starts_at"]) < local_now()+timedelta(hours=4): raise APIError("Bookings can only be changed at least 4 hours before the appointment")
                if action=="cancel":
                    db.execute("UPDATE bookings SET status='cancelled' WHERE id=? AND status='confirmed'",(bid,))
                    db.execute("UPDATE memberships SET credits_remaining=credits_remaining+1 WHERE id=?",(row["membership_id"],))
                    db.execute("INSERT INTO ledger(user_id,membership_id,delta,reason,actor_id) VALUES(?,?,?,?,?)",(user["id"],row["membership_id"],1,"Credit returned for customer-cancelled booking",user["id"]))
                    audit(db,user["id"],"booking_cancelled_by_customer",{"booking_id":bid,"credit_returned":1})
                    self.send_json({"ok":True}); return
                if action!="reschedule": raise APIError("Unsupported booking action")
                try: starts=datetime.fromisoformat(str(data.get("starts_at","")))
                except (TypeError,ValueError): raise APIError("Choose a valid appointment time")
                if starts==datetime.fromisoformat(row["starts_at"]): raise APIError("Choose a different appointment time")
                settings={r["key"]:r["value"] for r in db.execute("SELECT * FROM settings")}; service=int(settings["service_minutes"]); transit=int(settings["transit_minutes"])
                d=starts.date(); opening=set(map(int,settings["open_days"].split(","))); oh,om=map(int,settings["open_time"].split(":")); ch,cm=map(int,settings["close_time"].split(":")); close=datetime.combine(d,time(ch,cm))
                if d.weekday() not in opening or starts<datetime.combine(d,time(oh,om)) or starts+timedelta(minutes=service)>close: raise APIError("This appointment is outside operating hours")
                if starts<local_now()+timedelta(hours=int(settings["notice_hours"])) or d>local_today()+timedelta(days=int(settings["advance_days"])): raise APIError("This appointment is outside the booking window")
                end=starts+timedelta(minutes=service+transit)
                if db.execute("SELECT 1 FROM blocks WHERE team_id IS NULL AND starts_at < ? AND ends_at > ?",(end.isoformat(),starts.isoformat())).fetchone(): raise APIError("This time is blocked")
                teams=db.execute("SELECT * FROM teams WHERE active=1 ORDER BY id").fetchall(); assigned=None
                for team in teams:
                    if db.execute("SELECT 1 FROM blocks WHERE team_id=? AND starts_at < ? AND ends_at > ?",(team["id"],end.isoformat(),starts.isoformat())).fetchone(): continue
                    clash=db.execute("SELECT 1 FROM bookings WHERE team_id=? AND id<>? AND status IN ('confirmed','completed') AND starts_at < ? AND datetime(starts_at, '+' || (service_minutes+transit_minutes) || ' minutes') > ? LIMIT 1",(team["id"],bid,end.isoformat(),starts.isoformat())).fetchone()
                    if not clash: assigned=team; break
                if not assigned: raise APIError("That appointment was just taken. Choose another time")
                db.execute("UPDATE bookings SET starts_at=?,team_id=?,service_minutes=?,transit_minutes=? WHERE id=?",(starts.isoformat(timespec="minutes"),assigned["id"],service,transit,bid))
                audit(db,user["id"],"booking_rescheduled_by_customer",{"booking_id":bid,"starts_at":starts.isoformat(timespec="minutes"),"team_id":assigned["id"]})
            self.send_json({"ok":True}); return
        if path == "/api/admin/plans":
            user=self.user(admin=True); name=str(data.get("name","")).strip(); credits=int(data.get("credits",0)); price=int(data.get("price_rupees",0)); days=int(data.get("validity_days",0))
            if not name or not 1<=credits<=100 or not 0<=price<=1000000 or not 1<=days<=3650: raise APIError("Enter a name, 1–100 washes, a valid rupee price, and 1–3650 validity days")
            with connect() as db:
                db.execute("INSERT INTO plans(name,description,credits,price_paise,validity_days) VALUES(?,?,?,?,?)",(name,str(data.get("description","")).strip(),credits,price*100,days))
                audit(db,user["id"],"membership_plan_created",{"name":name,"credits":credits,"price_rupees":price,"validity_days":days})
            self.send_json({"ok":True},201); return
        if path.startswith("/api/admin/"):
            user=self.user(admin=True)
            if path=="/api/admin/verify-payment":
                mid=int(data.get("membership_id",0)); approved=bool(data.get("approved"))
                with connect() as db:
                    db.execute("BEGIN IMMEDIATE"); m=db.execute("SELECT * FROM memberships WHERE id=?",(mid,)).fetchone()
                    if not m or m["status"]!="pending": raise APIError("Pending payment not found")
                    if approved:
                        plan=db.execute("SELECT * FROM plans WHERE id=?",(m["plan_id"],)).fetchone(); start=local_today(); expiry=start+timedelta(days=plan["validity_days"]-1)
                        db.execute("UPDATE memberships SET status='active',credits_remaining=?,starts_on=?,expires_on=? WHERE id=?",(plan["credits"],start.isoformat(),expiry.isoformat(),mid)); db.execute("INSERT INTO ledger(user_id,membership_id,delta,reason,actor_id) VALUES(?,?,?,?,?)",(m["user_id"],mid,plan["credits"],"Membership activated after payment verification",user["id"]))
                        audit(db,user["id"],"payment_verified",{"membership_id":mid,"customer_id":m["user_id"],"credits":plan["credits"]})
                    else:
                        db.execute("UPDATE memberships SET status='rejected' WHERE id=?",(mid,))
                        audit(db,user["id"],"payment_rejected",{"membership_id":mid,"customer_id":m["user_id"]})
                self.send_json({"ok":True}); return
            if path=="/api/admin/credits":
                mid=int(data.get("membership_id",0)); delta=int(data.get("delta",0)); reason=str(data.get("reason","")).strip()
                if not -100<=delta<=100 or delta==0 or not reason: raise APIError("Enter a non-zero adjustment and reason")
                with connect() as db:
                    m=db.execute("SELECT * FROM memberships WHERE id=?",(mid,)).fetchone()
                    if not m or m["credits_remaining"]+delta<0: raise APIError("Membership not found or adjustment would make credits negative")
                    db.execute("UPDATE memberships SET credits_remaining=credits_remaining+? WHERE id=?",(delta,mid)); db.execute("INSERT INTO ledger(user_id,membership_id,delta,reason,actor_id) VALUES(?,?,?,?,?)",(m["user_id"],mid,delta,reason,user["id"]))
                    audit(db,user["id"],"credits_adjusted",{"membership_id":mid,"delta":delta,"reason":reason})
                self.send_json({"ok":True}); return
            if path=="/api/admin/settings":
                values=data.get("settings",{}); allowed={"area","service_minutes","transit_minutes","open_time","close_time","open_days","notice_hours","advance_days"}
                with connect() as db: merged={r["key"]:r["value"] for r in db.execute("SELECT * FROM settings")}
                merged.update({k:str(v) for k,v in values.items() if k in allowed})
                try:
                    opening=time.fromisoformat(merged["open_time"]); closing=time.fromisoformat(merged["close_time"])
                    days={int(x) for x in merged["open_days"].split(",")}
                    service=int(merged["service_minutes"]); transit=int(merged["transit_minutes"]); notice=int(merged["notice_hours"]); advance=int(merged["advance_days"])
                    if not merged["area"].strip() or closing<=opening or not days or any(d<0 or d>6 for d in days) or not 15<=service<=720 or not 0<=transit<=480 or not 0<=notice<=168 or not 1<=advance<=365: raise ValueError()
                except Exception: raise APIError("Check the service area, hours, operating days, and booking limits")
                with connect() as db:
                    for k,v in values.items():
                        if k in allowed: db.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(k,str(v)))
                    audit(db,user["id"],"operating_settings_updated",{k:v for k,v in values.items() if k in allowed})
                self.send_json({"ok":True}); return
            if path=="/api/admin/teams":
                name=str(data.get("name","")).strip(); area=str(data.get("area","")).strip()
                if not name or not area: raise APIError("Team name and service area are required")
                with connect() as db:
                    db.execute("INSERT INTO teams(name,area) VALUES(?,?)",(name,area)); audit(db,user["id"],"team_created",{"name":name,"area":area})
                self.send_json({"ok":True},201); return
            if path=="/api/admin/plan":
                plan_id=int(data.get("plan_id",0)); active=bool(data.get("active"))
                with connect() as db:
                    row=db.execute("SELECT id,name,active FROM plans WHERE id=?",(plan_id,)).fetchone()
                    if not row: raise APIError("Plan not found",404)
                    db.execute("UPDATE plans SET active=? WHERE id=?",(1 if active else 0,plan_id))
                    audit(db,user["id"],"membership_plan_status_changed",{"plan_id":plan_id,"name":row["name"],"active":active})
                self.send_json({"ok":True}); return
            if path=="/api/admin/team":
                team_id=int(data.get("team_id",0)); active=bool(data.get("active"))
                with connect() as db:
                    team=db.execute("SELECT id,name FROM teams WHERE id=?",(team_id,)).fetchone()
                    if not team: raise APIError("Team not found",404)
                    if not active and db.execute("SELECT 1 FROM bookings WHERE team_id=? AND status='confirmed' AND starts_at>? LIMIT 1",(team_id,local_now().isoformat())).fetchone(): raise APIError("Move its upcoming bookings to another team before deactivating it")
                    db.execute("UPDATE teams SET active=? WHERE id=?",(1 if active else 0,team_id))
                    audit(db,user["id"],"team_status_changed",{"team_id":team_id,"name":team["name"],"active":active})
                self.send_json({"ok":True}); return
            if path=="/api/admin/blocks":
                try: start=datetime.fromisoformat(data.get("starts_at")); end=datetime.fromisoformat(data.get("ends_at"))
                except Exception: raise APIError("Choose a valid blocked period")
                if end<=start: raise APIError("End must be after start")
                label=str(data.get("label","Blocked")).strip() or "Blocked"; raw_team_id=data.get("team_id"); team_id=int(raw_team_id) if raw_team_id not in (None, "") else None
                with connect() as db:
                    (team_id is None or db.execute("SELECT 1 FROM teams WHERE id=? AND active=1",(team_id,)).fetchone()) or (_ for _ in ()).throw(APIError("Choose an active team")); db.execute("INSERT INTO blocks(starts_at,ends_at,label,team_id) VALUES(?,?,?,?)",(start.isoformat(),end.isoformat(),label,team_id)); audit(db,user["id"],"period_blocked",{"starts_at":start.isoformat(),"ends_at":end.isoformat(),"label":label,"team_id":team_id})
                self.send_json({"ok":True},201); return
            if path=="/api/admin/booking":
                bid=int(data.get("booking_id",0)); action=str(data.get("action",""))
                with LOCK, connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    row=db.execute("SELECT * FROM bookings WHERE id=?",(bid,)).fetchone()
                    if not row: raise APIError("Booking not found",404)
                    if action=="cancel" and row["status"]=="confirmed":
                        db.execute("UPDATE bookings SET status='cancelled' WHERE id=?",(bid,)); db.execute("UPDATE memberships SET credits_remaining=credits_remaining+1 WHERE id=?",(row["membership_id"],)); db.execute("INSERT INTO ledger(user_id,membership_id,delta,reason,actor_id) VALUES(?,?,?,?,?)",(row["user_id"],row["membership_id"],1,"Credit returned for cancelled booking",user["id"]))
                        audit(db,user["id"],"booking_cancelled",{"booking_id":bid,"credit_returned":1})
                    elif action=="reschedule" and row["status"]=="confirmed":
                        try: starts=datetime.fromisoformat(str(data.get("starts_at","")))
                        except (TypeError,ValueError): raise APIError("Choose a valid appointment time")
                        if starts==datetime.fromisoformat(row["starts_at"]): raise APIError("Choose a different appointment time")
                        settings={r["key"]:r["value"] for r in db.execute("SELECT * FROM settings")}; service=int(settings["service_minutes"]); transit=int(settings["transit_minutes"])
                        d=starts.date(); opening=set(map(int,settings["open_days"].split(","))); oh,om=map(int,settings["open_time"].split(":")); ch,cm=map(int,settings["close_time"].split(":")); close=datetime.combine(d,time(ch,cm))
                        if d.weekday() not in opening or starts<datetime.combine(d,time(oh,om)) or starts+timedelta(minutes=service)>close: raise APIError("This appointment is outside operating hours")
                        if starts<local_now()+timedelta(hours=int(settings["notice_hours"])) or d>local_today()+timedelta(days=int(settings["advance_days"])): raise APIError("This appointment is outside the booking window")
                        end=starts+timedelta(minutes=service+transit)
                        if db.execute("SELECT 1 FROM blocks WHERE team_id IS NULL AND starts_at < ? AND ends_at > ?",(end.isoformat(),starts.isoformat())).fetchone(): raise APIError("This time is blocked")
                        teams=db.execute("SELECT * FROM teams WHERE active=1 ORDER BY id").fetchall(); assigned=None
                        for team in teams:
                            if db.execute("SELECT 1 FROM blocks WHERE team_id=? AND starts_at < ? AND ends_at > ?",(team["id"],end.isoformat(),starts.isoformat())).fetchone(): continue
                            clash=db.execute("SELECT 1 FROM bookings WHERE team_id=? AND id<>? AND status IN ('confirmed','completed') AND starts_at < ? AND datetime(starts_at, '+' || (service_minutes+transit_minutes) || ' minutes') > ? LIMIT 1",(team["id"],bid,end.isoformat(),starts.isoformat())).fetchone()
                            if not clash: assigned=team; break
                        if not assigned: raise APIError("That appointment was just taken. Choose another time")
                        db.execute("UPDATE bookings SET starts_at=?,team_id=?,service_minutes=?,transit_minutes=? WHERE id=?",(starts.isoformat(timespec="minutes"),assigned["id"],service,transit,bid))
                        audit(db,user["id"],"booking_rescheduled_by_admin",{"booking_id":bid,"starts_at":starts.isoformat(timespec="minutes"),"team_id":assigned["id"]})
                    elif action=="complete":
                        db.execute("UPDATE bookings SET status='completed' WHERE id=?",(bid,)); audit(db,user["id"],"booking_completed",{"booking_id":bid})
                    elif action=="team":
                        team=int(data.get("team_id",0)); clash=db.execute("SELECT 1 FROM bookings WHERE team_id=? AND id<>? AND status IN ('confirmed','completed') AND starts_at < datetime(?,'+' || (?+?) || ' minutes') AND datetime(starts_at,'+' || (service_minutes+transit_minutes) || ' minutes') > ?",(team,bid,row["starts_at"],row["service_minutes"],row["transit_minutes"],row["starts_at"])).fetchone()
                        if clash: raise APIError("That team is busy during this booking")
                        if not db.execute("SELECT 1 FROM teams WHERE id=? AND active=1",(team,)).fetchone(): raise APIError("Choose an active team")
                        db.execute("UPDATE bookings SET team_id=? WHERE id=?",(team,bid))
                        audit(db,user["id"],"booking_team_changed",{"booking_id":bid,"team_id":team})
                    else: raise APIError("Unsupported booking action")
                self.send_json({"ok":True}); return
            raise APIError("Not found",404)
        raise APIError("Not found",404)

    def cookie_token(self):
        return self.headers.get("Cookie", "").split("ct_session=",1)[-1].split(";",1)[0] if "ct_session=" in self.headers.get("Cookie","") else ""

    def login_session(self, uid):
        token=secrets.token_urlsafe(32); expires=(datetime.utcnow()+timedelta(days=14)).isoformat()
        with connect() as db: db.execute("INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,?)",(token,uid,expires))
        secure="; Secure" if COOKIE_SECURE else ""
        self.send_response(200); self.send_header("Set-Cookie", "ct_session="+token+"; HttpOnly; SameSite=Lax; Path=/; Max-Age=1209600"+secure)
        self.send_header("Content-Type","application/json"); body=b'{"ok":true}'; self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)


if __name__ == "__main__":
    init_db()
    print("Carsthetix running at http://%s:%s" % (HOST,PORT))
    ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()

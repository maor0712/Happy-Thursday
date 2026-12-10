import os, sqlite3, json, hmac, secrets, base64, re, time, threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from pathlib import Path
from http.cookies import SimpleCookie
ROOT=Path(__file__).parent
DB=os.getenv('DB_PATH',str(ROOT/'orders.sqlite'))
PASSWORD=os.getenv('ADMIN_PASSWORD')
if not PASSWORD: raise SystemExit('Set ADMIN_PASSWORD before starting')
SECRET=os.getenv('SESSION_SECRET',secrets.token_hex(32)).encode()
RESTAURANTS=['שווארמה','פרנה','חומוס']
FAILS={}; FAIL_LOCK=threading.Lock()
def db():
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
with db() as c:
 c.executescript('CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, week TEXT, name TEXT, restaurant TEXT, meal TEXT); CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT); CREATE TABLE IF NOT EXISTS menu_images(id INTEGER PRIMARY KEY AUTOINCREMENT, restaurant TEXT, mime TEXT, data BLOB);')
def now(): return datetime.now(ZoneInfo('Asia/Jerusalem'))
def week():
 # The round is the upcoming Thursday (today, if it is Thursday), so orders taken early go to the right round.
 n=now(); return (n.date()+timedelta(days=(3-n.weekday())%7)).isoformat()
def today(): return now().date().isoformat()
def get(c,k,default=''):
 r=c.execute('SELECT value FROM settings WHERE key=?',(k,)).fetchone(); return r[0] if r else default
def put(c,k,v): c.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',(k,v))
def isopen(c):
 # A manual open/close lasts until the end of the day it was set; then the schedule takes over again.
 n=now(); mode=get(c,'mode:'+today()); return mode=='open' or (mode!='closed' and n.weekday()==3 and n.strftime('%H:%M')<get(c,'cutoff','10:30'))
def hidden(c): return [r for r in RESTAURANTS if get(c,'hidden:'+r)=='1']
def oneline(s): return ', '.join(x for x in (l.strip(' \t,') for l in str(s).splitlines()) if x)
def signature(s): return hmac.digest(SECRET,s.encode(),'sha256').hex()
IMG=re.compile(r'data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)')
MAX_IMAGES=10
def add_image(c,r,v):
 m=IMG.fullmatch(v) if isinstance(v,str) and len(v)<=6_000_000 else None
 if not m: return False
 c.execute('INSERT INTO menu_images(restaurant,mime,data) VALUES (?,?,?)',(r,'image/'+m[1],base64.b64decode(m[2],validate=True))); return True
def menus(c): return {r:[x[0] for x in c.execute('SELECT id FROM menu_images WHERE restaurant=? ORDER BY id',(r,))] for r in RESTAURANTS}
with db() as c:
 for r in RESTAURANTS:
  v=get(c,'menu:'+r)
  if v:
   try: add_image(c,r,v)
   except ValueError: pass
  c.execute('DELETE FROM settings WHERE key=?',('menu:'+r,))
class Handler(BaseHTTPRequestHandler):
 def admin(self):
  try:
   cookie=SimpleCookie(self.headers.get('Cookie','')); token=cookie['session'].value; ts,sig=token.split('.'); return int(ts)>int(datetime.now().timestamp()) and hmac.compare_digest(sig,signature(ts))
  except Exception: return False
 def reply(self,data,status=200,cookie=None):
  b=json.dumps(data,ensure_ascii=False).encode(); self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff');
  if cookie: self.send_header('Set-Cookie',cookie)
  self.end_headers(); self.wfile.write(b)
 def do_GET(self):
  if self.path.split('?')[0] in ('/','/index.html'):
   b=(ROOT/'index.html').read_bytes(); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.end_headers(); self.wfile.write(b); return
  if self.path.startswith('/menu/'):
   with db() as c:
    try: row=c.execute('SELECT mime,data FROM menu_images WHERE id=?',(int(self.path[6:]),)).fetchone()
    except ValueError: row=None
   if row:
    self.send_response(200); self.send_header('Content-Type',row[0]); self.send_header('Content-Length',str(len(row[1]))); self.send_header('Cache-Control','public, max-age=31536000, immutable'); self.send_header('X-Content-Type-Options','nosniff'); self.end_headers(); self.wfile.write(row[1]); return
  with db() as c:
   if self.path=='/api/status': return self.reply({'week':week(),'open':isopen(c),'cutoff':get(c,'cutoff','10:30'),'menus':menus(c),'hidden':hidden(c),'manual':get(c,'mode:'+today()) in ('open','closed'),'admin':self.admin()})
   if self.path.startswith('/api/orders') and self.admin():
    from urllib.parse import urlparse,parse_qs
    w=parse_qs(urlparse(self.path).query).get('week',[week()])[0]; return self.reply({'orders':[dict(r) for r in c.execute('SELECT * FROM orders WHERE week=? ORDER BY id',(w,))],'weeks':[r[0] for r in c.execute('SELECT DISTINCT week FROM orders ORDER BY week DESC')]})
  self.reply({'error':'אין הרשאה או שהכתובת לא קיימת'},404)
 def do_POST(self):
  try:
   if int(self.headers.get('Content-Length',0))>7_000_000: return self.reply({'error':'קובץ גדול מדי'},413)
   if self.headers.get('Content-Type','').split(';')[0]!='application/json': return self.reply({'error':'בקשה לא תקינה'},400)
   d=json.loads(self.rfile.read(int(self.headers.get('Content-Length',0)))); p=self.path
   if not isinstance(d,dict): return self.reply({'error':'בקשה לא תקינה'},400)
   if p=='/api/login':
    ip=self.headers.get('X-Real-IP') or (self.headers.get('X-Forwarded-For') or self.client_address[0]).split(',')[0].strip(); t=time.time()
    with FAIL_LOCK:
     recent=[x for x in FAILS.get(ip,[]) if t-x<900]; FAILS[ip]=recent
     if len(recent)>=8: return self.reply({'error':'יותר מדי ניסיונות. נסו שוב בעוד 15 דקות'},429)
    if not hmac.compare_digest(str(d.get('password','')).encode(),PASSWORD.encode()):
     with FAIL_LOCK: FAILS.setdefault(ip,[]).append(t)
     time.sleep(1); return self.reply({'error':'סיסמה שגויה'},403)
    ts=str(int(datetime.now().timestamp())+86400); secure='; Secure' if os.getenv('SECURE_COOKIE','1')=='1' else ''; return self.reply({'ok':True},cookie=f'session={ts}.{signature(ts)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400'+secure)
   if p=='/api/logout': return self.reply({'ok':True},cookie='session=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict')
   with db() as c:
    if p=='/api/order':
     if not isopen(c): return self.reply({'error':'ההזמנות סגורות'},409)
     n=str(d.get('name','')).strip(); m=oneline(d.get('meal','')); r=d.get('restaurant')
     if not n or len(n)>80 or not m or len(m)>1000 or r not in RESTAURANTS: return self.reply({'error':'יש למלא את כל השדות'},400)
     if r in hidden(c): return self.reply({'error':'לא ניתן להזמין מהמסעדה הזו כרגע'},409)
     c.execute('INSERT INTO orders(week,name,restaurant,meal) VALUES (?,?,?,?)',(week(),n,r,m)); c.commit(); return self.reply({'ok':True})
    if not self.admin(): return self.reply({'error':'אין הרשאה'},403)
    if p=='/api/mode' and d.get('mode') in ['open','closed','auto']: put(c,'mode:'+today(),d['mode'])
    elif p=='/api/cutoff' and re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d',str(d.get('cutoff',''))): put(c,'cutoff',d['cutoff'])
    elif p=='/api/menu' and d.get('restaurant') in RESTAURANTS:
     if c.execute('SELECT COUNT(*) FROM menu_images WHERE restaurant=?',(d['restaurant'],)).fetchone()[0]>=MAX_IMAGES: return self.reply({'error':f'אפשר עד {MAX_IMAGES} תמונות לכל מסעדה'},400)
     if not add_image(c,d['restaurant'],d.get('image')): return self.reply({'error':'תמונה לא תקינה'},400)
    elif p=='/api/visibility' and d.get('restaurant') in RESTAURANTS: put(c,'hidden:'+d['restaurant'],'1' if d.get('hidden') else '')
    elif p=='/api/menu/delete': c.execute('DELETE FROM menu_images WHERE id=?',(int(d['id']),))
    elif p=='/api/delete': c.execute('DELETE FROM orders WHERE id=?',(int(d['id']),))
    elif p=='/api/edit':
     n=str(d.get('name','')).strip(); m=oneline(d.get('meal','')); r=d.get('restaurant')
     if not n or len(n)>80 or not m or len(m)>1000 or r not in RESTAURANTS: return self.reply({'error':'פרטים לא תקינים'},400)
     c.execute('UPDATE orders SET name=?,restaurant=?,meal=? WHERE id=?',(n,r,m,int(d['id'])))
    else: return self.reply({'error':'בקשה לא תקינה'},400)
    c.commit(); return self.reply({'ok':True})
  except (ValueError,KeyError,TypeError,AttributeError): return self.reply({'error':'בקשה לא תקינה'},400)
  except sqlite3.Error: return self.reply({'error':'שגיאה זמנית בשמירה, נסו שוב'},503)
if __name__=='__main__': ThreadingHTTPServer(('0.0.0.0',int(os.getenv('PORT','8000'))),Handler).serve_forever()

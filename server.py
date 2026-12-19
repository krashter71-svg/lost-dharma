from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from datetime import datetime
import hashlib, hmac, json, os, time, threading, re
from pathlib import Path

CODE=os.environ['ACCESS_CODE'].encode()
if len(CODE)<12: raise ValueError('ACCESS_CODE must be at least 12 characters')
SECRET=os.environ['SESSION_SECRET'].encode()
if len(SECRET)<32: raise ValueError('SESSION_SECRET must be at least 32 characters')
dt=datetime.fromisoformat(os.environ['START_AT'].replace('Z','+00:00'))
if dt.tzinfo is None: raise ValueError('START_AT must include timezone')
START=dt.timestamp()
END=START+int(os.environ.get('ACCESS_MINUTES','60'))*60
if END<=START: raise ValueError('ACCESS_MINUTES must be positive')
PAGE=(Path(__file__).parent/'index.html').read_bytes()
VIDEO=Path(__file__).parent/'background.mp4'
SIG=hmac.new(SECRET,str(START).encode()+b'|'+str(END).encode()+b'|'+CODE,hashlib.sha256).hexdigest()
LOCK=threading.Lock()
FAILURES=[]
SECURE=os.environ.get('LOCAL_TEST')!='1'

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)
    def reply(self,status,body,ctype='application/json; charset=utf-8',cookie=None):
        if not isinstance(body,bytes):body=json.dumps(body,ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type',ctype)
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Referrer-Policy','no-referrer')
        if cookie:self.send_header('Set-Cookie',cookie)
        self.end_headers()
        if self.command!='HEAD':self.wfile.write(body)
    def authorized(self):
        try:
            c=SimpleCookie(self.headers.get('Cookie',''))
            return START<=time.time()<END and hmac.compare_digest(c['session'].value.encode(),SIG.encode())
        except (KeyError,ValueError):return False
    def serve_video(self):
        size=VIDEO.stat().st_size
        start,end=0,size-1
        status=200
        header=self.headers.get('Range')
        if header:
            match=re.fullmatch(r'bytes=(\d*)-(\d*)',header)
            if match:
                a,b=match.groups()
                if a:
                    start=int(a);end=min(size-1,int(b)) if b else size-1
                elif b and int(b)>0:
                    start=max(0,size-int(b))
                else: start=size
            else: start=size
            if start>=size or start>end:
                self.send_response(416)
                self.send_header('Content-Range',f'bytes */{size}')
                self.send_header('Content-Length','0')
                self.end_headers();return
            status=206
        length=end-start+1
        self.send_response(status)
        self.send_header('Content-Type','video/mp4')
        self.send_header('Accept-Ranges','bytes')
        self.send_header('Content-Length',str(length))
        self.send_header('Cache-Control','public, max-age=3600')
        self.send_header('X-Content-Type-Options','nosniff')
        if status==206:self.send_header('Content-Range',f'bytes {start}-{end}/{size}')
        self.end_headers()
        if self.command=='HEAD':return
        try:
            with VIDEO.open('rb') as f:
                f.seek(start)
                while length:
                    block=f.read(min(length,65536))
                    if not block:break
                    self.wfile.write(block);length-=len(block)
        except (BrokenPipeError,ConnectionResetError,TimeoutError):pass
    def do_GET(self):
        if self.path=='/background.mp4':return self.serve_video()
        if self.path=='/health':return self.reply(200,{'ok':True})
        if self.path in ('/','/index.html'):return self.reply(200,PAGE,'text/html; charset=utf-8')
        if self.path=='/api/time':
            if not self.authorized():return self.reply(401,{'error':'Доступ закрыт'})
            now=time.time()
            return self.reply(200,{'elapsed':now-START,'remaining_access':max(0,END-now)})
        self.reply(404,{'error':'Not found'})
    def do_HEAD(self):
        self.do_GET()
    def do_POST(self):
        if self.path!='/api/login':return self.reply(404,{'error':'Not found'})
        now=time.time()
        if now<START:return self.reply(403,{'error':'Сеанс ещё не начался'})
        if now>=END:return self.reply(403,{'error':'Время доступа истекло'})
        with LOCK:
            FAILURES[:]=[x for x in FAILURES if now-x<60]
            blocked=len(FAILURES)>=20
        if blocked:return self.reply(429,{'error':'Слишком много попыток. Подождите минуту.'})
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=2048:raise ValueError
            code=json.loads(self.rfile.read(n))['code']
            if not isinstance(code,str):raise ValueError
            valid=hmac.compare_digest(code.encode(),CODE)
        except (KeyError,ValueError,TypeError):return self.reply(400,{'error':'Неверный запрос'})
        if not valid:
            with LOCK:FAILURES.append(now)
            return self.reply(401,{'error':'Неверный код доступа'})
        flags='; Secure' if SECURE else ''
        self.reply(200,{'ok':True},cookie=f'session={SIG}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max(1,int(END-now))}'+flags)

if __name__=='__main__':
    ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','8000'))),Handler).serve_forever()

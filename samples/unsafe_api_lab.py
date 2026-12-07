"""Intentionally vulnerable local demo API, for AuthScope controlled lab ONLY.

Run: python samples/unsafe_api_lab.py
Listens on 127.0.0.1:8765; never expose to public networks.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

USERS={'lab-alice': {'id':1,'username':'alice','role':'user','is_verified':False},
       'lab-bob': {'id':2,'username':'bob','role':'user','is_verified':False},
       'lab-admin': {'id':3,'username':'admin','role':'admin','is_verified':True}}
ORDERS={101:{'id':101,'owner_id':1,'product':'Sample laptop','total':100},
        202:{'id':202,'owner_id':2,'product':'Sample phone','total':200}}


class LabHandler(BaseHTTPRequestHandler):
    server_version='AuthScopeDemo/1.0'
    def reply(self,status,data):
        body=json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.end_headers()
        self.wfile.write(body)

    def identity(self):
        header=self.headers.get('Authorization','')
        return USERS.get(header.removeprefix('Bearer ')) if header.startswith('Bearer ') else None

    def do_GET(self):
        path=urlsplit(self.path).path
        user=self.identity()
        if not user: return self.reply(401,{'error':'unauthenticated'})
        if path.startswith('/api/secure-orders/'):
            try: order=ORDERS.get(int(path.removeprefix('/api/secure-orders/')))
            except ValueError: order=None
            if not order:return self.reply(404,{'error':'not found'})
            if order['owner_id'] != user['id']:
                return self.reply(403,{'error':'access denied'})
            return self.reply(200,order)
        if path=='/api/secure-admin/users':
            if user['role']!='admin':return self.reply(403,{'error':'admin required'})
            return self.reply(200,{'users':[{'id':u['id'],'role':u['role']} for u in USERS.values()]})
        if path.startswith('/api/orders/'):
            try: order=ORDERS.get(int(path.removeprefix('/api/orders/')))
            except ValueError: order=None
            if not order:return self.reply(404,{'error':'not found'})
            # Intentionally vulnerable BOLA: no owner_id authorization check!
            return self.reply(200,order)
        if path=='/api/admin/users':
            # Intentionally vulnerable BFLA: checks auth but not admin role!
            return self.reply(200,{'users':[{'id':u['id'],'role':u['role']} for u in USERS.values()]})
        if path=='/api/profile':
            # Intentionally vulnerable BOPLA-read: internal_score exposed.
            return self.reply(200,dict(user,internal_score=91))
        return self.reply(404,{'error':'not found'})

    def do_PATCH(self):
        path=urlsplit(self.path).path
        user=self.identity()
        if not user: return self.reply(401,{'error':'unauthenticated'})
        if path !='/api/profile': return self.reply(404,{'error':'not found'})
        length=int(self.headers.get('Content-Length',0))
        if length>2048: return self.reply(413,{'error':'oversized'})
        try:
            body=json.loads(self.rfile.read(length))
            if not isinstance(body,dict): raise ValueError
        except (ValueError,UnicodeDecodeError):
            return self.reply(400,{'error':'invalid JSON'})
        # Intentionally vulnerable mass assignment: allows role update.
        for field in ('username','role','is_verified'):
            if field in body:user[field]=body[field]
        return self.reply(200,dict(user))

    def log_message(self,*args):
        # Avoid accidental token logs even when requests fail.
        pass


if __name__=='__main__':
    print('INTENTIONALLY VULNERABLE AuthScope Lab at http://127.0.0.1:8765')
    print('Tokens: lab-alice, lab-bob, lab-admin | Ctrl+C to stop')
    ThreadingHTTPServer(('127.0.0.1',8765),LabHandler).serve_forever()

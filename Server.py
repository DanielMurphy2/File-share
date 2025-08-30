import socket, ssl, threading, os, pickle, shutil, tempfile, secrets, hashlib, time

HOST = '127.0.0.1'
PORT = 443
BASE_DIR = r'D:\\'
RECYCLE_BIN = os.path.join(BASE_DIR, '$Recycle.Bin')
CERTFILE = 'cert.pem'
KEYFILE = 'key.pem'
CHUNK_SIZE = 1024*1024
lock = threading.Lock()

# ---------------- Authentication ----------------
VALID_CLIENTS = set()
REGISTERING_ALLOWED = True
NONCES = {}

def generate_challenges(machine_id):
    nonces = [secrets.token_bytes(64) for _ in range(5)]
    NONCES[machine_id] = nonces
    print(f"[DEBUG] Generated nonces for {machine_id[:8]}...")
    return nonces

def verify_client(machine_id, hashes):
    if machine_id not in VALID_CLIENTS:
        if REGISTERING_ALLOWED:
            VALID_CLIENTS.add(machine_id)
            print(f"[+] Registered new client: {machine_id[:8]}...")
            return True
        else:
            return False

    nonces = NONCES.get(machine_id)
    if not nonces or len(hashes) != len(nonces):
        print(f"[ERROR] Invalid nonce count for {machine_id[:8]}...")
        return False

    expected = [
        hashlib.shake_256(hashlib.sha3_512(n + machine_id.encode()).digest()).digest(512)
        for n in nonces
    ]
    result = expected == hashes
    print(f"[DEBUG] Verification for {machine_id[:8]}: {result}")
    return result

# ---------------- Networking ----------------
def send_pickle(conn, obj):
    data = pickle.dumps(obj)
    size = len(data)
    conn.sendall(size.to_bytes(8,'big'))
    for i in range(0, size, CHUNK_SIZE):
        conn.sendall(data[i:i+CHUNK_SIZE])

def recv_pickle(conn):
    try:
        size_bytes = conn.recv(8)
        if not size_bytes:
            return None
        size = int.from_bytes(size_bytes,'big')
        data = b''
        while len(data) < size:
            packet = conn.recv(CHUNK_SIZE)
            if not packet:
                raise ConnectionError("Socket closed while receiving data")
            data += packet
        return pickle.loads(data)
    except Exception as e:
        print(f"[ERROR] Failed to receive: {e}")
        return None

# ---------------- Client Handler ----------------
def handle_client(conn, addr):
    print(f"[+] Connected: {addr}")
    try:
        machine_id = None
        while True:
            req = recv_pickle(conn)
            if req is None:
                break

            action = req.get('action')
            if action == 'challenge':
                machine_id = req.get('machine_id')
                nonces = generate_challenges(machine_id)
                send_pickle(conn, {'status':'ok','nonces':nonces})
                continue

            if action == 'auth_request':
                machine_id = req.get('machine_id')
                hashes = req.get('hashes')
                if verify_client(machine_id, hashes):
                    send_pickle(conn, {'status':'ok'})
                else:
                    send_pickle(conn, {'status':'error','message':'Unauthorized'})
                continue

            if not machine_id or machine_id not in VALID_CLIENTS:
                send_pickle(conn, {'status':'error','message':'Authenticate first'})
                continue

            path = os.path.join(BASE_DIR, req.get('path',''))
            content = req.get('content', None)

            try:
                with lock:
                    if action == 'list':
                        if os.path.exists(path):
                            entries = []
                            for e in os.listdir(path):
                                if any(x in os.path.join(path,e) for x in ('$Recycle.Bin','System Volume Information','.ini')):
                                    continue
                                full = os.path.join(path,e)
                                entries.append({
                                    'name': e,
                                    'is_dir': os.path.isdir(full),
                                    'size': os.path.getsize(full) if os.path.isfile(full) else None
                                })
                            send_pickle(conn, {'status':'ok','entries':entries})
                            print(f"[DEBUG] Sent list of {len(entries)} items for {machine_id[:8]} at {path}")
                        else:
                            send_pickle(conn, {'status':'error','message':'Path not found'})
                            print(f"[WARN] Path not found: {path}")

                    elif action == 'read_file':
                        if os.path.isfile(path):
                            with open(path,'rb') as f:
                                send_pickle(conn, {'status':'ok','content':f.read()})
                        elif os.path.isdir(path) and req.get('zip',False):
                            tmp_zip = tempfile.mktemp(suffix='.zip')
                            shutil.make_archive(tmp_zip.replace('.zip',''),'zip',path)
                            with open(tmp_zip,'rb') as f:
                                send_pickle(conn, {'status':'ok','content':f.read()})
                            os.remove(tmp_zip)
                        else:
                            send_pickle(conn, {'status':'error','message':'File not found'})

                    elif action == 'write_file':
                        os.makedirs(os.path.dirname(path), exist_ok=True)
                        with open(path,'wb') as f:
                            f.write(content)
                        send_pickle(conn, {'status':'ok'})

                    elif action == 'delete':
                        os.makedirs(RECYCLE_BIN, exist_ok=True)
                        dest = os.path.join(RECYCLE_BIN, os.path.basename(path))
                        shutil.move(path,dest)
                        send_pickle(conn, {'status':'ok'})

                    elif action == 'mkdir':
                        os.makedirs(path, exist_ok=True)
                        send_pickle(conn, {'status':'ok'})

                    elif action == 'rename':
                        dst = os.path.join(BASE_DIR, content)
                        os.makedirs(os.path.dirname(dst), exist_ok=True)
                        shutil.move(path,dst)
                        send_pickle(conn, {'status':'ok'})

                    elif action == 'copy':
                        dst = os.path.join(BASE_DIR, content)
                        if os.path.isdir(path):
                            shutil.copytree(path,dst)
                        else:
                            shutil.copy2(path,dst)
                        send_pickle(conn, {'status':'ok'})

                    else:
                        send_pickle(conn, {'status':'error','message':'Unknown action'})
            except Exception as e:
                send_pickle(conn, {'status':'error','message':str(e)})
                print(f"[ERROR] Exception handling request: {e}")
    finally:
        conn.close()
        print(f"[-] Disconnected: {addr}")

# ---------------- Server Startup ----------------
def start_server():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=CERTFILE, keyfile=KEYFILE)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((HOST, PORT))
    server.listen(5)
    print(f"[+] TLS server listening on {HOST}:{PORT}")

    while True:
        conn, addr = server.accept()
        tls_conn = context.wrap_socket(conn, server_side=True)
        threading.Thread(target=handle_client, args=(tls_conn, addr), daemon=True).start()

if __name__=="__main__":
    start_server()

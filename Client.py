import os, socket, pickle, tempfile, shutil, zipfile, time, threading
import tkinter as tk
from tkinter import ttk, filedialog, simpledialog, messagebox
import hashlib
import ssl
import pcinfo

REMOTE_HOST = '127.0.0.1'
REMOTE_PORT = 443
CERTFILE = 'cert.pem'
CHUNK_SIZE = 1024 * 1024
RECYCLE_BIN = '$Recycle.Bin'

# ---------------- Wait for pcinfo ----------------
while pcinfo.info == 'Generating...':
    time.sleep(1)

# ---------------- TLS + Auth Helpers ----------------
def send_pickle(conn, obj):
    data = pickle.dumps(obj)
    size = len(data)
    conn.sendall(size.to_bytes(8, 'big'))
    for i in range(0, size, CHUNK_SIZE):
        conn.sendall(data[i:i+CHUNK_SIZE])

def recv_pickle(conn):
    size_bytes = conn.recv(8)
    if not size_bytes:
        raise ConnectionError("Socket closed while receiving 8 bytes")
    size = int.from_bytes(size_bytes, 'big')
    data = b''
    while len(data) < size:
        packet = conn.recv(min(CHUNK_SIZE, size - len(data)))
        if not packet:
            raise ConnectionError("Socket closed while receiving data")
        data += packet
    return pickle.loads(data)

def connect_tls():
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(CERTFILE)
    sock = socket.create_connection((REMOTE_HOST, REMOTE_PORT))
    tls_sock = context.wrap_socket(sock, server_hostname=REMOTE_HOST)
    return tls_sock

def authenticate():
    with connect_tls() as conn:
        # Request nonces
        send_pickle(conn, {'action': 'challenge', 'machine_id': pcinfo.info})
        resp = recv_pickle(conn)
        if resp.get('status') != 'ok':
            return False
        nonces = resp.get('nonces', [])

        # Compute hashes
        hashes = [
            hashlib.shake_256(hashlib.sha3_512(n + pcinfo.info.encode()).digest()).digest(512)
            for n in nonces
        ]

        # Send hashes to server
        send_pickle(conn, {'action': 'auth_request', 'machine_id': pcinfo.info, 'hashes': hashes})
        resp2 = recv_pickle(conn)
        return resp2.get('status') == 'ok'

# ---------------- Request Remote Helper ----------------
def request_remote(action, path, content=None, zip_folder=False, copy_to=None):
    try:
        with connect_tls() as s:
            # Authenticate each connection
            send_pickle(s, {'action': 'challenge', 'machine_id': pcinfo.info})
            resp = recv_pickle(s)
            if resp.get('status') != 'ok':
                return {'status': 'error', 'message': 'Failed auth challenge'}
            nonces = resp.get('nonces', [])
            hashes = [hashlib.shake_256(hashlib.sha3_512(n + pcinfo.info.encode()).digest()).digest(512) for n in nonces]
            send_pickle(s, {'action': 'auth_request', 'machine_id': pcinfo.info, 'hashes': hashes})
            resp2 = recv_pickle(s)
            if resp2.get('status') != 'ok':
                return {'status': 'error', 'message': 'Authentication failed'}

            payload = {'action': action, 'path': path}
            if content is not None:
                payload['content'] = content
            if zip_folder:
                payload['zip'] = True
            if copy_to is not None:
                payload['content'] = copy_to
            send_pickle(s, payload)
            return recv_pickle(s)
    except Exception as e:
        return {'status': 'error', 'message': str(e)}

# ---------------- Helper Functions ----------------
def format_size(size_bytes):
    if size_bytes is None:
        return ""
    size = float(size_bytes)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size < 1024:
            return f"{size:.2f} {unit}".replace('.00','')
        size /= 1024
    return f"{size:.2f} PB".replace('.00','')

# ---------------- Upload Dialog ----------------
class UploadChoiceDialog(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title("Upload")
        self.resizable(False, False)
        self.choice = None
        tk.Label(self, text="Upload a folder or files?").pack(padx=20, pady=10)

        btn_frame = tk.Frame(self)
        btn_frame.pack(pady=10)
        tk.Button(btn_frame, text="Folder", width=10, command=self.select_folder).pack(side='left', padx=5)
        tk.Button(btn_frame, text="File(s)", width=10, command=self.select_files).pack(side='right', padx=5)

        self.transient(parent)
        self.grab_set()
        self.wait_window()

    def select_folder(self):
        self.choice = True
        self.destroy()

    def select_files(self):
        self.choice = False
        self.destroy()

# ---------------- Main GUI ----------------
class RemoteFileExplorer(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Remote File Explorer (TLS Auth)")
        self.geometry("1100x600")

        self.clipboard = {}
        self.cut_mode = False
        self.current_folder = ''
        self.history = ['']
        self.history_index = 0

        self.create_ui()
        self.root_node = self.tree.insert('', 'end', text="Root", open=True, values=('Folder',))
        self.tree.insert(self.root_node, 'end', text='loading...')
        self.populate_tree(parent_node=self.root_node)
        self.navigate_to('', add_history=False)

    # ---------------- UI ----------------
    def create_ui(self):
        toolbar = tk.Frame(self)
        toolbar.pack(side='top', fill='x')

        tk.Button(toolbar, text="Back", command=self.go_back).pack(side='left', padx=2)
        tk.Button(toolbar, text="Forward", command=self.go_forward).pack(side='left', padx=2)

        for txt, cmd in [
            ('Upload', self.upload),
            ('Download', self.download),
            ('Copy', self.copy),
            ('Cut', self.cut),
            ('Paste', self.paste),
            ('Delete', self.delete),
            ('Rename', self.rename),
            ('New Folder', self.new_folder),
        ]:
            tk.Button(toolbar, text=txt, command=cmd).pack(side='left', padx=2, pady=2)

        self.path_var = tk.StringVar()
        entry = tk.Entry(toolbar, textvariable=self.path_var, width=80)
        entry.pack(side='left', padx=5)
        entry.bind('<Return>', self.on_path_enter)

        self.tree = ttk.Treeview(self)
        self.tree.pack(side='left', fill='y')
        self.tree.heading("#0", text="Folders", anchor='w')
        self.tree.bind('<<TreeviewOpen>>', self.on_open_tree)

        self.file_list = ttk.Treeview(self, columns=('size', 'type'))
        self.file_list.heading('#0', text='Name', anchor='w')
        self.file_list.heading('size', text='Size', anchor='w')
        self.file_list.heading('type', text='Type', anchor='w')
        self.file_list.column('size', width=100)
        self.file_list.column('type', width=100)
        self.file_list.pack(side='right', fill='both', expand=True)
        self.file_list.bind('<Double-1>', self.on_file_list_double_click)
        self.file_list.bind('<Return>', self.on_file_list_double_click)

    # ---------------- Tree ----------------
    def populate_tree(self, parent_node=None, path=''):
        if parent_node is None:
            parent_node = self.root_node

        for child in self.tree.get_children(parent_node):
            self.tree.delete(child)

        resp = request_remote('list', path)
        if resp['status'] != 'ok':
            return

        for e in resp['entries']:
            if e['is_dir']:
                node_id = self.tree.insert(parent_node, 'end', text=e['name'], values=('Folder',))
                self.tree.insert(node_id, 'end', text='loading...')
            else:
                self.tree.insert(parent_node, 'end', text=e['name'], values=('File',))

    def get_tree_path(self, node_id):
        parts = []
        while node_id and node_id != self.root_node:
            parts.insert(0, self.tree.item(node_id, 'text'))
            node_id = self.tree.parent(node_id)
        return os.path.join(*parts) if parts else ''

    def on_open_tree(self, event):
        node_id = self.tree.focus()
        path = self.get_tree_path(node_id)
        self.populate_tree(node_id, path)

    # ---------------- File List ----------------
    def populate_file_list(self, folder_path):
        self.current_folder = folder_path
        self.path_var.set(folder_path if folder_path else "\\")
        self.file_list.delete(*self.file_list.get_children())
        resp = request_remote('list', folder_path)
        if resp['status'] != 'ok':
            return
        for e in resp['entries']:
            ftype = 'Folder' if e['is_dir'] else 'File'
            size = format_size(e.get('size', 0)) if not e['is_dir'] else ''
            self.file_list.insert('', 'end', text=e['name'], values=(size, ftype))

    def get_selected_file(self):
        sel = self.file_list.focus()
        if sel:
            return self.file_list.item(sel, 'text')
        return ''

    def get_selected_folder(self):
        return self.current_folder

    # ---------------- History ----------------
    def navigate_to(self, folder_path, add_history=True):
        folder_path = folder_path.strip()
        if add_history:
            if self.history_index < len(self.history) - 1:
                self.history = self.history[:self.history_index + 1]
            self.history.append(folder_path)
            self.history_index += 1
        self.populate_file_list(folder_path)

    def go_back(self):
        if self.history_index > 0:
            self.history_index -= 1
            self.populate_file_list(self.history[self.history_index])

    def go_forward(self):
        if self.history_index < len(self.history) - 1:
            self.history_index += 1
            self.populate_file_list(self.history[self.history_index])

    def on_path_enter(self, event):
        path = self.path_var.get().strip()
        self.navigate_to(path, add_history=True)

    # ---------------- File Operations ----------------
    def upload(self):
        folder_path = self.get_selected_folder() or ''
        dialog = UploadChoiceDialog(self)
        if dialog.choice is None:
            return

        def worker():
            if dialog.choice:
                temp_root = tk.Tk()
                temp_root.withdraw()
                path = filedialog.askdirectory(parent=temp_root, title="Select folder to upload")
                temp_root.destroy()
                if not path:
                    return
                for root_dir, dirs, files in os.walk(path):
                    rel_root = os.path.relpath(root_dir, path)
                    for d in dirs:
                        request_remote('mkdir', os.path.join(folder_path, rel_root, d))
                    for f in files:
                        with open(os.path.join(root_dir, f), 'rb') as fi:
                            content = fi.read()
                        request_remote('write_file', os.path.join(folder_path, rel_root, f), content)
            else:
                temp_root = tk.Tk()
                temp_root.withdraw()
                paths = filedialog.askopenfilenames(parent=temp_root, title="Select file(s) to upload")
                temp_root.destroy()
                if not paths:
                    return
                for p in paths:
                    fname = os.path.basename(p)
                    with open(p, 'rb') as f:
                        content = f.read()
                    request_remote('write_file', os.path.join(folder_path, fname), content)

        threading.Thread(target=worker, daemon=True).start()
        self.after(5000, self.populate_file_list, folder_path)
        self.after(5000, self.populate_tree, parent_node=self.root_node)

    # ---------------- Download ----------------
    def download(self):
        folder_path = self.get_selected_folder()
        f = self.get_selected_file()
        if not f:
            return
        full_path = os.path.join(folder_path, f)

        def worker():
            temp_root = tk.Tk()
            temp_root.withdraw()

            resp = request_remote('list', full_path)
            is_folder = (resp['status'] == 'ok' and any(True for e in resp['entries']))

            if is_folder:
                save_to = filedialog.asksaveasfilename(parent=temp_root, initialfile=f+'.zip', defaultextension=".zip")
                if not save_to:
                    temp_root.destroy()
                    return

                tmp_dir = tempfile.mkdtemp()
                try:
                    def fetch_folder(remote_path, local_path):
                        resp = request_remote('list', remote_path)
                        if resp['status'] != 'ok':
                            return
                        for e in resp['entries']:
                            if e['name'] in ('$Recycle.Bin','System Volume Information'):
                                continue
                            rpath = os.path.join(remote_path,e['name'])
                            lpath = os.path.join(local_path,e['name'])
                            if e['is_dir']:
                                os.makedirs(lpath, exist_ok=True)
                                fetch_folder(rpath, lpath)
                            else:
                                r = request_remote('read_file', rpath)
                                if r['status'] == 'ok':
                                    with open(lpath,'wb') as f:
                                        f.write(r['content'])
                    fetch_folder(full_path,tmp_dir)
                    shutil.make_archive(save_to[:-4],'zip',tmp_dir)
                    messagebox.showinfo("Downloaded", f"Saved {f} to {save_to}",parent=temp_root)
                finally:
                    shutil.rmtree(tmp_dir)
                    temp_root.destroy()
            else:
                save_to = filedialog.asksaveasfilename(parent=temp_root, initialfile=f)
                if save_to:
                    r = request_remote('read_file', full_path)
                    if r['status'] != 'ok':
                        temp_root.destroy()
                        return
                    with open(save_to,'wb') as out:
                        out.write(r['content'])
                    messagebox.showinfo("Downloaded", f"Saved {f} to {save_to}",parent=temp_root)
                temp_root.destroy()

        threading.Thread(target=worker, daemon=True).start()

    # ---------------- Clipboard / Copy/Cut/Paste ----------------
    def copy(self):
        f = self.get_selected_file()
        folder = self.get_selected_folder()
        if f:
            self.clipboard = {'path': os.path.join(folder,f)}
            self.cut_mode = False

    def cut(self):
        f = self.get_selected_file()
        folder = self.get_selected_folder()
        if f:
            self.clipboard = {'path': os.path.join(folder,f)}
            self.cut_mode = True

    def paste(self):
        folder = self.get_selected_folder()
        if not self.clipboard:
            return
        src = self.clipboard['path']
        fname = os.path.basename(src)
        dst = os.path.join(folder,fname)
        action = 'rename' if self.cut_mode else 'copy'
        resp = request_remote(action, src, copy_to=dst)
        if resp['status'] == 'ok':
            if self.cut_mode:
                self.clipboard = {}
            self.populate_file_list(folder)

    # ---------------- Delete / Rename / New Folder ----------------
    def delete(self):
        folder_path = self.get_selected_folder()
        f = self.get_selected_file()
        if not f:
            return
        src = os.path.join(folder_path,f)
        dest = os.path.join(folder_path, RECYCLE_BIN, f)
        request_remote('mkdir', os.path.join(folder_path, RECYCLE_BIN))
        request_remote('rename', src, copy_to=dest)
        self.populate_file_list(folder_path)

    def rename(self):
        folder_path = self.get_selected_folder()
        f = self.get_selected_file()
        if not f:
            return
        new_name = simpledialog.askstring("Rename","New name:")
        if not new_name:
            return
        src = os.path.join(folder_path,f)
        dst = os.path.join(folder_path,new_name)
        request_remote('rename', src, copy_to=dst)
        self.populate_file_list(folder_path)

    def new_folder(self):
        folder_path = self.get_selected_folder()
        name = simpledialog.askstring("New Folder","Folder name:")
        if not name:
            return
        path = os.path.join(folder_path,name)
        request_remote('mkdir', path)
        self.populate_file_list(folder_path)

    # ---------------- Double Click ----------------
    def on_file_list_double_click(self, event):
        sel = self.file_list.focus()
        if not sel:
            return
        name = self.file_list.item(sel,'text')
        ftype = self.file_list.item(sel,'values')[1]
        if ftype == 'Folder':
            self.navigate_to(os.path.join(self.current_folder,name))
        else:
            self.download()

    # ---------------- Refresh ----------------
    def refresh(self):
        if self.current_folder != '':
            self.populate_file_list(self.current_folder)
        def refresh_node(node_id, path):
            if self.tree.item(node_id,'open'):
                self.populate_tree(node_id,path)
                for child in self.tree.get_children(node_id):
                    refresh_node(child,self.get_tree_path(child))
        refresh_node(self.root_node,'')

# ---------------- Main ----------------
if __name__=="__main__":
    app = RemoteFileExplorer()
    last_refresh = 0
    while True:
        if time.time()-last_refresh > 2.5:
            app.refresh()
            last_refresh = time.time()
        app.update()

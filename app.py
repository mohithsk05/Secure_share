from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, jsonify
from pymongo import MongoClient
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from datetime import datetime, timedelta
from bson.objectid import ObjectId
import os, io, base64, mimetypes

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'secureshare-secret-key-2024')

# ── MongoDB ──────────────────────────────────────────────────────────────────
MONGO_URI = os.environ.get('MONGO_URI', 'mongodb://localhost:27017/')
client = MongoClient(MONGO_URI)
db = client['secure_share']
users_col     = db['users']
documents_col = db['documents']
access_col    = db['access_logs']

# ── Upload config ─────────────────────────────────────────────────────────────
ALLOWED_EXTENSIONS = {'pdf','png','jpg','jpeg','gif','docx','doc','xlsx','xls','txt','zip','pptx'}
MAX_FILE_MB = 50

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.',1)[1].lower() in ALLOWED_EXTENSIONS

def init_db():
    """Seed admin user if not present."""
    if not users_col.find_one({'role':'admin'}):
        users_col.insert_one({
            'email': 'admin@secureshare.com',
            'password': generate_password_hash('admin123'),
            'role': 'admin',
            'name': 'Administrator',
            'created_at': datetime.utcnow()
        })
    if not users_col.find_one({'email':'client@secureshare.com'}):
        users_col.insert_one({
            'email': 'client@secureshare.com',
            'password': generate_password_hash('client123'),
            'role': 'client',
            'name': 'Demo Client',
            'created_at': datetime.utcnow()
        })

# ── Auth helpers ──────────────────────────────────────────────────────────────
def login_required(role=None):
    from functools import wraps
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if 'user_id' not in session:
                flash('Please log in to continue.', 'error')
                return redirect(url_for('login'))
            if role and session.get('role') != role:
                flash('Access denied.', 'error')
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        return decorated
    return decorator

# ── Routes ────────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('admin_dashboard' if session['role']=='admin' else 'client_dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email    = request.form.get('email','').strip().lower()
        password = request.form.get('password','')
        user = users_col.find_one({'email': email})
        if user and check_password_hash(user['password'], password):
            session['user_id'] = str(user['_id'])
            session['role']    = user['role']
            session['name']    = user['name']
            session['email']   = user['email']
            # log login
            access_col.insert_one({
                'type': 'login',
                'user_id': str(user['_id']),
                'user_email': user['email'],
                'user_name': user['name'],
                'role': user['role'],
                'timestamp': datetime.utcnow(),
                'ip': request.remote_addr
            })
            return redirect(url_for('admin_dashboard' if user['role']=='admin' else 'client_dashboard'))
        flash('Invalid email or password.', 'error')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'success')
    return redirect(url_for('login'))

# ── Admin ─────────────────────────────────────────────────────────────────────
@app.route('/admin')
@login_required(role='admin')
def admin_dashboard():
    docs = list(documents_col.find().sort('uploaded_at', -1))
    now  = datetime.utcnow()
    for d in docs:
        d['expired']      = d.get('expiry_date') and d['expiry_date'] < now
        d['access_count'] = access_col.count_documents({'doc_id': str(d['_id']), 'type':'download'})
        # unique client logins total
    total_client_logins = access_col.count_documents({'type':'login','role':'client'})
    clients = list(users_col.find({'role':'client'}))
    return render_template('admin_dashboard.html',
        docs=docs, now=now,
        total_client_logins=total_client_logins,
        clients=clients)

@app.route('/admin/upload', methods=['POST'])
@login_required(role='admin')
def upload_file():
    if 'file' not in request.files:
        flash('No file selected.', 'error')
        return redirect(url_for('admin_dashboard'))
    file = request.files['file']
    if file.filename == '':
        flash('No file selected.', 'error')
        return redirect(url_for('admin_dashboard'))
    if not allowed_file(file.filename):
        flash('File type not allowed.', 'error')
        return redirect(url_for('admin_dashboard'))

    expiry_days = request.form.get('expiry_days', '').strip()
    expiry_date = None
    if expiry_days:
        try:
            expiry_date = datetime.utcnow() + timedelta(days=int(expiry_days))
        except ValueError:
            pass

    filename  = secure_filename(file.filename)
    file_data = file.read()
    mime_type = mimetypes.guess_type(filename)[0] or 'application/octet-stream'

    documents_col.insert_one({
        'filename':    filename,
        'original_name': file.filename,
        'mime_type':   mime_type,
        'file_data':   base64.b64encode(file_data).decode('utf-8'),
        'file_size':   len(file_data),
        'uploaded_by': session['email'],
        'uploaded_at': datetime.utcnow(),
        'expiry_date': expiry_date,
        'description': request.form.get('description','')
    })
    flash(f'"{file.filename}" uploaded successfully!', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/delete/<doc_id>', methods=['POST'])
@login_required(role='admin')
def delete_file(doc_id):
    doc = documents_col.find_one({'_id': ObjectId(doc_id)})
    if doc:
        documents_col.delete_one({'_id': ObjectId(doc_id)})
        flash(f'"{doc["original_name"]}" deleted.', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/doc/<doc_id>/access')
@login_required(role='admin')
def doc_access_log(doc_id):
    doc  = documents_col.find_one({'_id': ObjectId(doc_id)})
    if not doc:
        flash('Document not found.', 'error')
        return redirect(url_for('admin_dashboard'))
    logs = list(access_col.find({'doc_id': doc_id, 'type':'download'}).sort('timestamp',-1))
    return render_template('access_log.html', doc=doc, logs=logs)

@app.route('/admin/clients')
@login_required(role='admin')
def manage_clients():
    clients = list(users_col.find({'role':'client'}).sort('created_at',-1))
    for c in clients:
        c['login_count'] = access_col.count_documents({'user_id': str(c['_id']), 'type':'login'})
        c['last_login']  = access_col.find_one(
            {'user_id': str(c['_id']), 'type':'login'},
            sort=[('timestamp',-1)]
        )
    return render_template('manage_clients.html', clients=clients)

@app.route('/admin/clients/add', methods=['POST'])
@login_required(role='admin')
def add_client():
    email = request.form.get('email','').strip().lower()
    name  = request.form.get('name','').strip()
    pwd   = request.form.get('password','').strip()
    if users_col.find_one({'email': email}):
        flash('Email already registered.', 'error')
    else:
        users_col.insert_one({
            'email': email, 'name': name,
            'password': generate_password_hash(pwd),
            'role': 'client', 'created_at': datetime.utcnow()
        })
        flash(f'Client "{name}" added.', 'success')
    return redirect(url_for('manage_clients'))

@app.route('/admin/clients/delete/<uid>', methods=['POST'])
@login_required(role='admin')
def delete_client(uid):
    users_col.delete_one({'_id': ObjectId(uid), 'role':'client'})
    flash('Client removed.', 'success')
    return redirect(url_for('manage_clients'))

# ── Client ────────────────────────────────────────────────────────────────────
@app.route('/client')
@login_required(role='client')
def client_dashboard():
    now  = datetime.utcnow()
    docs = list(documents_col.find({'$or': [
        {'expiry_date': None},
        {'expiry_date': {'$gt': now}}
    ]}).sort('uploaded_at',-1))
    return render_template('client_dashboard.html', docs=docs, now=now)

@app.route('/client/download/<doc_id>')
@login_required(role='client')
def download_file(doc_id):
    doc = documents_col.find_one({'_id': ObjectId(doc_id)})
    if not doc:
        flash('File not found.', 'error')
        return redirect(url_for('client_dashboard'))
    if doc.get('expiry_date') and doc['expiry_date'] < datetime.utcnow():
        flash('This file has expired and is no longer available.', 'error')
        return redirect(url_for('client_dashboard'))

    access_col.insert_one({
        'type':       'download',
        'doc_id':     doc_id,
        'doc_name':   doc['original_name'],
        'user_id':    session['user_id'],
        'user_email': session['email'],
        'user_name':  session['name'],
        'timestamp':  datetime.utcnow(),
        'ip':         request.remote_addr
    })

    file_data = base64.b64decode(doc['file_data'])
    return send_file(
        io.BytesIO(file_data),
        mimetype=doc['mime_type'],
        as_attachment=True,
        download_name=doc['original_name']
    )

# ── API endpoints (AJAX) ──────────────────────────────────────────────────────
@app.route('/api/stats')
@login_required(role='admin')
def api_stats():
    now = datetime.utcnow()
    return jsonify({
        'total_docs':     documents_col.count_documents({}),
        'active_docs':    documents_col.count_documents({'$or':[{'expiry_date':None},{'expiry_date':{'$gt':now}}]}),
        'expired_docs':   documents_col.count_documents({'expiry_date':{'$lte':now}}),
        'total_clients':  users_col.count_documents({'role':'client'}),
        'total_logins':   access_col.count_documents({'type':'login','role':'client'}),
        'total_downloads':access_col.count_documents({'type':'download'}),
    })

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)

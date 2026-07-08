# SecureShare — Flask + MongoDB File Sharing System

A full-featured secure document sharing platform with separate Admin and Client panels.

## Features

### Admin Panel
- Upload documents (PDF, images, Word, Excel, ZIP, etc.)
- Set expiry time per document (auto-expires for clients)
- Delete documents
- View access logs per document (who downloaded, when, from what IP)
- Stats: total docs, client logins, downloads, expired docs
- Add / remove client accounts

### Client Panel
- View all active (non-expired) documents
- Download any file
- File search

### System
- All data (users, files, logs) stored in **MongoDB**
- Passwords hashed with Werkzeug
- Files stored as base64 in MongoDB (no disk storage needed)
- Session-based auth with role check on every route

---

## Setup

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Start MongoDB
Make sure MongoDB is running locally:
```bash
mongod --dbpath /data/db
```
Or use a MongoDB Atlas connection string.

### 3. Configure environment
```bash
cp .env.example .env
# Edit .env with your SECRET_KEY and MONGO_URI
```

### 4. Run the app
```bash
python app.py
```

App runs at: **http://localhost:5000**

---

## Default Credentials (auto-created on first run)

| Role   | Email                    | Password   |
|--------|--------------------------|------------|
| Admin  | admin@secureshare.com    | admin123   |
| Client | client@secureshare.com   | client123  |

> **Change these immediately in production!**

---

## MongoDB Collections

| Collection    | Purpose                                    |
|---------------|--------------------------------------------|
| `users`       | Admin and client accounts                  |
| `documents`   | File metadata + base64 file data           |
| `access_logs` | Login events and download events           |

---

## Production Notes

- Set `debug=False` in `app.py`
- Use `gunicorn` or `uWSGI` as WSGI server
- Use environment variables for `SECRET_KEY` and `MONGO_URI`
- For large files, consider GridFS (MongoDB) instead of base64 in documents
- Add HTTPS (TLS) via reverse proxy (nginx/caddy)

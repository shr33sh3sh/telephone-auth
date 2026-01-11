# File: web/app.py
from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    jwt_required,
    get_jwt_identity
)
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet
import psycopg2
from psycopg2 import Error
import csv
import io
import os
import base64
from datetime import timedelta

app = Flask(__name__)

# Configuration
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET_KEY', 'super-secret-key-change-in-production')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=24)

# Encryption key (in production, store this securely in environment variable)
ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY', Fernet.generate_key().decode())
cipher_suite = Fernet(ENCRYPTION_KEY.encode() if isinstance(ENCRYPTION_KEY, str) else ENCRYPTION_KEY)

# Initialize JWT
jwt = JWTManager(app)

def get_db_connection():
    """Get database connection using environment variables"""
    try:
        conn = psycopg2.connect(
            host=os.getenv('DATABASE_HOST', 'localhost'),
            database=os.getenv('DATABASE_NAME', 'phone_directory'),
            user=os.getenv('DATABASE_USER', 'postgres'),
            password=os.getenv('DATABASE_PASSWORD', 'postgres'),
            port=os.getenv('DATABASE_PORT', '5432')
        )
        return conn
    except Error as e:
        app.logger.error(f"Database connection error: {e}")
        raise

# Encryption helpers
def encrypt_data(data):
    """Encrypt sensitive data"""
    if not data:
        return None
    return cipher_suite.encrypt(data.encode()).decode()

def decrypt_data(encrypted_data):
    """Decrypt sensitive data"""
    if not encrypted_data:
        return None
    try:
        return cipher_suite.decrypt(encrypted_data.encode()).decode()
    except Exception as e:
        app.logger.error(f"Decryption error: {e}")
        return None

# ========================
# Authentication Routes
# ========================

@app.route('/')
def home():
    """Redirect to login"""
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return render_template('login.html')

    data = request.json if request.is_json else request.form
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400

    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("SELECT id, username, password_hash FROM users WHERE username = %s", (username,))
        user = cursor.fetchone()

        if user and check_password_hash(user[2], password):
            # Create simple token with just user id as string
            access_token = create_access_token(identity=str(user[0]))
            
            print(f"✓ Login successful for user: {user[1]} (ID: {user[0]})")
            print(f"✓ Token generated (length: {len(access_token)})")
            
            return jsonify({
                'access_token': access_token,
                'message': 'Login successful',
                'username': user[1]
            }), 200
        else:
            return jsonify({'error': 'Invalid username or password'}), 401
    except Error as e:
        app.logger.error(f"Login error: {e}")
        return jsonify({'error': 'Database error'}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Register a new user"""
    if request.method == 'GET':
        return render_template('register.html')
    
    # POST request handling
    data = request.json if request.is_json else request.form
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    # Validation
    if len(username) < 3:
        return jsonify({'error': 'Username must be at least 3 characters'}), 400
    
    if len(password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters'}), 400

    hashed_password = generate_password_hash(password)

    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            "INSERT INTO users (username, password_hash) VALUES (%s, %s) RETURNING id",
            (username, hashed_password)
        )
        user_id = cursor.fetchone()[0]
        conn.commit()
        
        print(f"✓ New user registered: {username} (ID: {user_id})")
        
        return jsonify({
            'message': 'User registered successfully', 
            'user_id': user_id
        }), 201
    except psycopg2.IntegrityError:
        conn.rollback()
        return jsonify({'error': 'Username already exists'}), 400
    except Error as e:
        conn.rollback()
        app.logger.error(f"Registration error: {e}")
        return jsonify({'error': 'Registration failed'}), 500
    finally:
        cursor.close()
        conn.close()

# ========================
# Protected Main App Route
# ========================

@app.route('/app')
def main_app():
    """Serve the main contacts application"""
    return render_template('index.html')

@app.route('/secrets')
def secrets_page():
    """Serve the secrets manager page"""
    return render_template('secrets.html')

# ========================
# Protected API Routes
# ========================

@app.route('/api/contacts', methods=['GET'])
@jwt_required()
def get_contacts():
    """Get all contacts or search"""
    current_user_id = get_jwt_identity()
    print(f"✓ GET /api/contacts - User ID: {current_user_id}")
    
    search = request.args.get('search', '')
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        if search:
            cursor.execute("""
                SELECT id, name, phone, address 
                FROM contacts 
                WHERE name ILIKE %s OR phone ILIKE %s OR address ILIKE %s
                ORDER BY name
            """, (f'%{search}%', f'%{search}%', f'%{search}%'))
        else:
            cursor.execute("SELECT id, name, phone, address FROM contacts ORDER BY name")
        
        contacts = cursor.fetchall()
        return jsonify([{
            'id': c[0],
            'name': c[1],
            'phone': c[2],
            'address': c[3]
        } for c in contacts])
    except Error as e:
        app.logger.error(f"Error fetching contacts: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/contacts', methods=['POST'])
@jwt_required()
def add_contact():
    """Add new contact"""
    current_user_id = get_jwt_identity()
    print(f"✓ POST /api/contacts - User ID: {current_user_id}")
    
    data = request.json
    if not data or 'name' not in data or 'phone' not in data:
        return jsonify({'error': 'Name and phone are required'}), 400
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute(
            "INSERT INTO contacts (name, phone, address) VALUES (%s, %s, %s) RETURNING id",
            (data['name'], data['phone'], data.get('address', ''))
        )
        
        contact_id = cursor.fetchone()[0]
        conn.commit()
        return jsonify({
            'id': contact_id, 
            'message': 'Contact added successfully!'
        }), 201
    except psycopg2.IntegrityError:
        return jsonify({'error': 'Phone number already exists'}), 400
    except Error as e:
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/contacts/<int:contact_id>', methods=['PUT'])
@jwt_required()
def update_contact(contact_id):
    """Update existing contact"""
    current_user_id = get_jwt_identity()
    print(f"✓ PUT /api/contacts/{contact_id} - User ID: {current_user_id}")
    
    data = request.json
    if not data or 'name' not in data or 'phone' not in data:
        return jsonify({'error': 'Name and phone are required'}), 400
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute("""
            UPDATE contacts 
            SET name = %s, phone = %s, address = %s 
            WHERE id = %s
        """, (data['name'], data['phone'], data.get('address', ''), contact_id))
        
        conn.commit()
        if cursor.rowcount == 0:
            return jsonify({'error': 'Contact not found'}), 404
        
        return jsonify({'message': 'Contact updated successfully!'})
    except Error as e:
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/contacts/<int:contact_id>', methods=['DELETE'])
@jwt_required()
def delete_contact(contact_id):
    """Delete contact"""
    current_user_id = get_jwt_identity()
    print(f"✓ DELETE /api/contacts/{contact_id} - User ID: {current_user_id}")
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute("DELETE FROM contacts WHERE id = %s", (contact_id,))
        conn.commit()
        
        if cursor.rowcount == 0:
            return jsonify({'error': 'Contact not found'}), 404
        
        return jsonify({'message': 'Contact deleted successfully!'})
    except Error as e:
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/contacts/export', methods=['GET'])
@jwt_required()
def export_contacts():
    """Export contacts as CSV"""
    current_user_id = get_jwt_identity()
    print(f"✓ GET /api/contacts/export - User ID: {current_user_id}")
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute("SELECT name, phone, address, created_at FROM contacts ORDER BY name")
        contacts = cursor.fetchall()
        
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['Name', 'Phone', 'Address', 'Created At'])
        writer.writerows(contacts)
        
        output.seek(0)
        return send_file(
            io.BytesIO(output.getvalue().encode('utf-8')),
            mimetype='text/csv',
            as_attachment=True,
            download_name='contacts_export.csv'
        )
    except Error as e:
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

# ========================
# Secrets Management API Routes
# ========================

@app.route('/api/secrets', methods=['GET'])
@jwt_required()
def get_secrets():
    """Get all secrets for current user"""
    current_user_id = get_jwt_identity()
    category = request.args.get('category', '')
    search = request.args.get('search', '')
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        query = "SELECT id, title, category, username, url, created_at FROM secrets WHERE user_id = %s"
        params = [current_user_id]
        
        if category:
            query += " AND category = %s"
            params.append(category)
        
        if search:
            query += " AND (title ILIKE %s OR username ILIKE %s)"
            params.extend([f'%{search}%', f'%{search}%'])
        
        query += " ORDER BY created_at DESC"
        
        cursor.execute(query, params)
        secrets = cursor.fetchall()
        
        return jsonify([{
            'id': s[0],
            'title': s[1],
            'category': s[2],
            'username': s[3],
            'url': s[4],
            'created_at': s[5].isoformat() if s[5] else None
        } for s in secrets])
    except Error as e:
        app.logger.error(f"Error fetching secrets: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/secrets/<int:secret_id>', methods=['GET'])
@jwt_required()
def get_secret_detail(secret_id):
    """Get single secret with decrypted data"""
    current_user_id = get_jwt_identity()
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute("""
            SELECT id, title, category, username, password_encrypted, 
                   api_key_encrypted, notes_encrypted, url, created_at 
            FROM secrets 
            WHERE id = %s AND user_id = %s
        """, (secret_id, current_user_id))
        
        secret = cursor.fetchone()
        
        if not secret:
            return jsonify({'error': 'Secret not found'}), 404
        
        return jsonify({
            'id': secret[0],
            'title': secret[1],
            'category': secret[2],
            'username': secret[3],
            'password': decrypt_data(secret[4]),
            'api_key': decrypt_data(secret[5]),
            'notes': decrypt_data(secret[6]),
            'url': secret[7],
            'created_at': secret[8].isoformat() if secret[8] else None
        })
    except Error as e:
        app.logger.error(f"Error fetching secret: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/secrets', methods=['POST'])
@jwt_required()
def add_secret():
    """Add new secret"""
    current_user_id = get_jwt_identity()
    data = request.json
    
    if not data or 'title' not in data:
        return jsonify({'error': 'Title is required'}), 400
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute("""
            INSERT INTO secrets 
            (user_id, title, category, username, password_encrypted, 
             api_key_encrypted, notes_encrypted, url) 
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s) 
            RETURNING id
        """, (
            current_user_id,
            data['title'],
            data.get('category', 'general'),
            data.get('username', ''),
            encrypt_data(data.get('password', '')),
            encrypt_data(data.get('api_key', '')),
            encrypt_data(data.get('notes', '')),
            data.get('url', '')
        ))
        
        secret_id = cursor.fetchone()[0]
        conn.commit()
        return jsonify({
            'id': secret_id, 
            'message': 'Secret saved successfully!'
        }), 201
    except Error as e:
        app.logger.error(f"Error adding secret: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/secrets/<int:secret_id>', methods=['PUT'])
@jwt_required()
def update_secret(secret_id):
    """Update existing secret"""
    current_user_id = get_jwt_identity()
    data = request.json
    
    if not data or 'title' not in data:
        return jsonify({'error': 'Title is required'}), 400
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute("""
            UPDATE secrets 
            SET title = %s, category = %s, username = %s, 
                password_encrypted = %s, api_key_encrypted = %s, 
                notes_encrypted = %s, url = %s 
            WHERE id = %s AND user_id = %s
        """, (
            data['title'],
            data.get('category', 'general'),
            data.get('username', ''),
            encrypt_data(data.get('password', '')),
            encrypt_data(data.get('api_key', '')),
            encrypt_data(data.get('notes', '')),
            data.get('url', ''),
            secret_id,
            current_user_id
        ))
        
        conn.commit()
        if cursor.rowcount == 0:
            return jsonify({'error': 'Secret not found'}), 404
        
        return jsonify({'message': 'Secret updated successfully!'})
    except Error as e:
        app.logger.error(f"Error updating secret: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/secrets/<int:secret_id>', methods=['DELETE'])
@jwt_required()
def delete_secret(secret_id):
    """Delete secret"""
    current_user_id = get_jwt_identity()
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute("DELETE FROM secrets WHERE id = %s AND user_id = %s", 
                      (secret_id, current_user_id))
        conn.commit()
        
        if cursor.rowcount == 0:
            return jsonify({'error': 'Secret not found'}), 404
        
        return jsonify({'message': 'Secret deleted successfully!'})
    except Error as e:
        app.logger.error(f"Error deleting secret: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/health')
def health():
    """Health check endpoint"""
    try:
        conn = get_db_connection()
        conn.close()
        return jsonify({'status': 'healthy', 'database': 'connected'}), 200
    except Exception as e:
        return jsonify({'status': 'unhealthy', 'error': str(e)}), 500

# Production Gunicorn entry point
if __name__ == '__main__':
    debug_mode = os.getenv('FLASK_DEBUG', 'false').lower() == 'true'
    print("=" * 50)
    print("Flask App Starting...")
    print(f"JWT Secret Key: {app.config['JWT_SECRET_KEY'][:20]}...")
    print("=" * 50)
    if debug_mode:
        app.run(debug=True, host='0.0.0.0', port=5000)
    else:
        app.run(host='0.0.0.0', port=5000)
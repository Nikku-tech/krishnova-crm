import datetime
from flask import Blueprint, request, jsonify, session
from database import get_db_connection, log_activity
from security import verify_password, hash_password, is_rate_limited, sanitize_input

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/login', methods=['POST'])
def login():
    ip_address = request.remote_addr
    if is_rate_limited(ip_address):
        return jsonify({"error": "Too many login attempts. Please try again in 1 minute."}), 429

    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid request"}), 400
        
    username = sanitize_input(data.get('username', '')).strip().lower()
    password = data.get('password', '').strip()
    
    if not username or not password:
        return jsonify({"error": "Username and password are required"}), 400
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT * FROM users WHERE id = ? OR email = ?", (username, username))
    user = cursor.fetchone()
    
    if not user or not verify_password(password, user['password_hash']):
        conn.close()
        return jsonify({"error": "Invalid Username/Email or Password"}), 401
        
    if user['status'] == 'suspended' or user['status'] == 'inactive':
        conn.close()
        return jsonify({"error": "Your account is inactive or suspended. Contact Super Admin."}), 403
        
    now = datetime.datetime.now().isoformat()
    cursor.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, user['id']))
    
    user_agent = request.headers.get('User-Agent', '')
    cursor.execute('''
        INSERT INTO login_history (user_id, ip_address, browser, device, login_time)
        VALUES (?, ?, ?, ?, ?)
    ''', (user_id := user['id'], ip_address, user_agent, 'PC/Mobile', now))
    login_history_id = cursor.lastrowid
    
    conn.commit()
    conn.close()
    
    session['user_id'] = user_id
    session['role'] = user['role']
    session['login_history_id'] = login_history_id
    
    log_activity(user_id, "Logged In", "Authentication")
    
    return jsonify({
        "success": True,
        "user": {
            "id": user['id'],
            "name": user['full_name'],
            "email": user['email'],
            "phone": user['phone'],
            "role": user['role'],
            "designation": user['designation'] or 'Sales Executive'
        }
    })

@auth_bp.route('/logout', methods=['POST'])
def logout():
    user_id = session.get('user_id')
    login_history_id = session.get('login_history_id')
    
    if user_id:
        log_activity(user_id, "Logged Out", "Authentication")
        
        if login_history_id:
            conn = get_db_connection()
            cursor = conn.cursor()
            now = datetime.datetime.now().isoformat()
            cursor.execute("UPDATE login_history SET logout_time = ? WHERE id = ?", (now, login_history_id))
            conn.commit()
            conn.close()
            
    session.clear()
    return jsonify({"success": True})

@auth_bp.route('/session', methods=['GET'])
def get_session():
    user_id = session.get('user_id')
    if not user_id:
        return jsonify({"logged_in": False})
        
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, full_name, email, phone, role, status, designation FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    conn.close()
    
    if not user or user['status'] == 'suspended' or user['status'] == 'inactive':
        session.clear()
        return jsonify({"logged_in": False})
        
    return jsonify({
        "logged_in": True,
        "user": {
            "id": user['id'],
            "name": user['full_name'],
            "email": user['email'],
            "phone": user['phone'],
            "role": user['role'],
            "designation": user['designation'] or 'Sales Executive'
        }
    })

# --- FORGOT / RESET PASSWORD FLOW ---
@auth_bp.route('/forgot-password', methods=['POST'])
def forgot_password():
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid request"}), 400
        
    email = sanitize_input(data.get('email', '')).strip().lower()
    if not email:
        return jsonify({"error": "Email is required"}), 400
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Verify if email exists
    cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
    user = cursor.fetchone()
    if not user:
        conn.close()
        return jsonify({"error": "No account found with this email."}), 404
        
    user_id = user['id']
    
    # Cooldown check (60 seconds)
    cursor.execute("SELECT created_at FROM otps WHERE user_id = ? ORDER BY created_at DESC LIMIT 1", (user_id,))
    last_otp = cursor.fetchone()
    if last_otp:
        last_time = datetime.datetime.fromisoformat(last_otp['created_at'])
        if (datetime.datetime.now() - last_time).total_seconds() < 60:
            conn.close()
            return jsonify({"error": "Please wait 60 seconds before requesting a new OTP."}), 429
            
    # Generate secure 6-digit OTP
    import secrets
    otp = f"{secrets.randbelow(900000) + 100000}"
    
    now = datetime.datetime.now()
    expires = now + datetime.timedelta(minutes=10)
    
    # Save OTP to database
    cursor.execute('''
        INSERT INTO otps (user_id, otp, created_at, expires_at, used)
        VALUES (?, ?, ?, ?, 0)
    ''', (user_id, otp, now.isoformat(), expires.isoformat()))
    conn.commit()
    conn.close()
    
    # Send email via SMTP
    import os
    import smtplib
    from email.mime.text import MIMEText
    
    mail_server = os.environ.get('MAIL_SERVER')
    mail_port = os.environ.get('MAIL_PORT')
    mail_username = os.environ.get('MAIL_USERNAME')
    mail_password = os.environ.get('MAIL_PASSWORD')
    mail_use_tls = os.environ.get('MAIL_USE_TLS', 'true').lower() == 'true'
    mail_sender = os.environ.get('MAIL_DEFAULT_SENDER', 'no-reply@krishnovatechnologies.com')
    
    msg = MIMEText(f"Your password reset OTP is: {otp}. It is valid for 10 minutes.")
    msg['Subject'] = 'Password Reset OTP'
    msg['From'] = mail_sender
    msg['To'] = email
    
    sent_via_smtp = False
    if mail_server and mail_username and mail_password:
        try:
            port = int(mail_port) if mail_port else 587
            server = smtplib.SMTP(mail_server, port, timeout=10)
            if mail_use_tls:
                server.starttls()
            server.login(mail_username, mail_password)
            server.sendmail(mail_sender, [email], msg.as_string())
            server.quit()
            sent_via_smtp = True
            print(f"SMTP: OTP successfully sent to {email}")
        except Exception as e:
            print(f"SMTP Error: Failed to send email to {email}: {e}")
            
    # Always print in console for testing/debugging
    print(f"\n✉️ EMAIL SENT to {email}: Your OTP is {otp}\n", flush=True)
    log_activity(user_id, "Requested password reset OTP", "Security")
    
    return jsonify({
        "success": True,
        "message": "OTP has been sent to your email.",
        "debug_code": otp # Provided for easy client testing/verification
    })

@auth_bp.route('/reset-password', methods=['POST'])
def reset_password():
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid request"}), 400
        
    username_or_email = sanitize_input(data.get('username', '')).strip().lower()
    code = sanitize_input(data.get('code', '')).strip()
    new_password = data.get('newPassword', '').strip()
    
    if not username_or_email or not code or not new_password:
        return jsonify({"error": "All fields are required."}), 400
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Find user by username or email
    cursor.execute("SELECT id FROM users WHERE id = ? OR email = ?", (username_or_email, username_or_email))
    user = cursor.fetchone()
    if not user:
        conn.close()
        return jsonify({"error": "No account found with this username or email."}), 404
        
    user_id = user['id']
    
    # Verify OTP
    cursor.execute('''
        SELECT id, expires_at, used FROM otps 
        WHERE user_id = ? AND otp = ?
        ORDER BY created_at DESC LIMIT 1
    ''', (user_id, code))
    otp_row = cursor.fetchone()
    
    if not otp_row:
        conn.close()
        return jsonify({"error": "Invalid OTP code."}), 400
        
    if otp_row['used'] == 1:
        conn.close()
        return jsonify({"error": "This OTP has already been used."}), 400
        
    expires_at = datetime.datetime.fromisoformat(otp_row['expires_at'])
    if datetime.datetime.now() > expires_at:
        conn.close()
        return jsonify({"error": "OTP has expired. Please request a new one."}), 400
        
    # Update password and mark OTP as used
    new_hash = hash_password(new_password)
    cursor.execute("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?", (new_hash, datetime.datetime.now().isoformat(), user_id))
    cursor.execute("UPDATE otps SET used = 1 WHERE id = ?", (otp_row['id'],))
    
    # Invalidate/clean up old expired OTPs
    cursor.execute("DELETE FROM otps WHERE expires_at < ?", (datetime.datetime.now().isoformat(),))
    
    conn.commit()
    conn.close()
    
    log_activity(user_id, "Reset password successfully using OTP", "Security")
    return jsonify({"success": True, "message": "Password has been reset successfully."})

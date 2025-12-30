import os
import re
import logging
import datetime
import pyotp
import qrcode
import io
import base64
import secrets
from flask import Flask, render_template, redirect, url_for, request, flash, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from flask_mail import Mail, Message

logging.basicConfig(filename='login_attempts.log', level=logging.INFO, 
                    format='%(asctime)s - %(message)s')

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-123'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'

app.config['MAIL_SERVER'] = 'smtp.googlemail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'poshta@gmail.com' 
app.config['MAIL_PASSWORD'] = 'password'
app.config['MAIL_DEFAULT_SENDER'] = 'poshta@gmail.com'

db = SQLAlchemy(app)
mail = Mail(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(150), nullable=False)

    is_active_account = db.Column(db.Boolean, default=False)
    activation_token = db.Column(db.String(100), nullable=True)
   
    failed_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

    two_factor_enabled = db.Column(db.Boolean, default=False)
    two_factor_secret = db.Column(db.String(32), nullable=True)

    reset_token = db.Column(db.String(100), nullable=True)
    reset_token_expiry = db.Column(db.DateTime, nullable=True)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

def validate_password_policy(password):
    if len(password) < 8: return False, "Пароль < 8 символів."
    if not re.search(r"[a-z]", password): return False, "Немає малих літер."
    if not re.search(r"[A-Z]", password): return False, "Немає великих літер."
    if not re.search(r"\d", password): return False, "Немає цифр."
    if not re.search(r"[ !#$%&'()*+,-./:;<=>?@[\]^_`{|}~]", password): return False, "Немає спецсимволу."
    return True, ""

@app.route('/')
def home():
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        num1, num2 = secrets.randbelow(10), secrets.randbelow(10)
        session['captcha_result'] = num1 + num2
        return render_template('register.html', captcha_q=f"{num1} + {num2}")

    if int(request.form.get('captcha')) != session.get('captcha_result'):
        flash("Невірна Captcha!", "danger")
        return redirect(url_for('register'))

    username = request.form.get('username')
    email = request.form.get('email')
    password = request.form.get('password')

    is_valid, msg = validate_password_policy(password)
    if not is_valid:
        flash(msg, "warning")
        return redirect(url_for('register'))

    hashed_pw = generate_password_hash(password, method='scrypt')
    activation_token = secrets.token_urlsafe(16)
    
    new_user = User(username=username, email=email, password=hashed_pw, activation_token=activation_token)
    
    try:
        db.session.add(new_user)
        db.session.commit()

        try:
            link = url_for('activate', token=activation_token, _external=True)
            msg = Message('Активація акаунту', recipients=[email])
            msg.body = f'Вітаємо! Для активації акаунту перейдіть за посиланням: {link}'
            mail.send(msg)
            flash("Реєстрація успішна! Лист активації відправлено на вашу пошту.", "success")
        except Exception as e:
            flash(f"Акаунт створено, але помилка відправки пошти: {e}", "warning")
            print(f"Mail Error: {e}")
        
        return redirect(url_for('login'))
    except Exception as e:
        flash("Помилка: Користувач з таким логіном або поштою вже існує.", "danger")
        return redirect(url_for('register'))

@app.route('/activate/<token>')
def activate(token):
    user = User.query.filter_by(activation_token=token).first()
    if user:
        user.is_active_account = True
        user.activation_token = None
        db.session.commit()
        flash("Акаунт активовано! Тепер можна увійти.", "success")
    else:
        flash("Невірний або прострочений токен.", "danger")
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user = User.query.filter_by(username=username).first()
        
        if not user:
            flash("Користувача не знайдено. Зареєструйтесь.", "info")
            return redirect(url_for('register'))

        if user.locked_until and user.locked_until > datetime.datetime.now():
            remaining = (user.locked_until - datetime.datetime.now()).seconds // 60 + 1
            flash(f"Акаунт заблоковано. Спробуйте через {remaining} хв.", "danger")
            logging.warning(f"Login attempt on LOCKED account: {username}")
            return redirect(url_for('login'))

        if check_password_hash(user.password, password):
            user.failed_attempts = 0
            user.locked_until = None
            db.session.commit()

            if not user.is_active_account:
                flash("Акаунт не активовано. Перевірте пошту.", "warning")
                return redirect(url_for('login'))

            if user.two_factor_enabled:
                session['2fa_user_id'] = user.id
                return redirect(url_for('verify_2fa'))

            login_user(user)
            logging.info(f"Successful login: {username}")
            return redirect(url_for('dashboard'))
        else:
            user.failed_attempts += 1
            logging.warning(f"Failed login attempt: {username}")
            
            if user.failed_attempts >= 3:
                user.locked_until = datetime.datetime.now() + datetime.timedelta(seconds=30)
                flash("3 невдалі спроби! Акаунт заблоковано на 30 сек.", "danger")
            else:
                flash("Невірний пароль.", "danger")
            
            db.session.commit()
            
    return render_template('login.html')

@app.route('/verify-2fa', methods=['GET', 'POST'])
def verify_2fa():
    if '2fa_user_id' not in session: return redirect(url_for('login'))
    
    if request.method == 'POST':
        user = User.query.get(session['2fa_user_id'])
        code = request.form.get('code')
        totp = pyotp.TOTP(user.two_factor_secret)
        
        if totp.verify(code):
            login_user(user)
            session.pop('2fa_user_id', None)
            return redirect(url_for('dashboard'))
        else:
            flash("Невірний код 2FA", "danger")
    return render_template('verify_2fa.html')

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', user=current_user)

@app.route('/setup-2fa')
@login_required
def setup_2fa():
    if not current_user.two_factor_secret:
        current_user.two_factor_secret = pyotp.random_base32()
        db.session.commit()
    
    totp = pyotp.TOTP(current_user.two_factor_secret)
    uri = totp.provisioning_uri(name=current_user.email, issuer_name="SecureApp")
    img = qrcode.make(uri)
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    img_str = base64.b64encode(buffered.getvalue()).decode()
    
    return render_template('setup_2fa.html', qr_code=img_str, secret=current_user.two_factor_secret)

@app.route('/toggle-2fa')
@login_required
def toggle_2fa():
    current_user.two_factor_enabled = not current_user.two_factor_enabled
    db.session.commit()
    status = "включено" if current_user.two_factor_enabled else "виключено"
    flash(f"2FA {status}", "info")
    return redirect(url_for('dashboard'))

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email')
        user = User.query.filter_by(email=email).first()
        if user:
            token = secrets.token_urlsafe(20)
            user.reset_token = token
            user.reset_token_expiry = datetime.datetime.now() + datetime.timedelta(minutes=15)
            db.session.commit()
            
            try:
                link = url_for('reset_password', token=token, _external=True)
                msg = Message('Відновлення паролю', recipients=[email])
                msg.body = f'Натисніть сюди для зміни паролю: {link}'
                mail.send(msg)
                flash("Інструкція відправлена на пошту.", "info")
            except Exception as e:
                flash(f"Помилка відправки: {e}", "danger")
        else:
            flash("Email не знайдено", "warning")
    return render_template('forgot_password.html')

@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    user = User.query.filter_by(reset_token=token).first()
    
    if not user or user.reset_token_expiry < datetime.datetime.now():
        flash("Токен недійсний або час вийшов.", "danger")
        return redirect(url_for('login'))
        
    if request.method == 'POST':
        new_pass = request.form.get('password')
        is_valid, msg = validate_password_policy(new_pass)
        if not is_valid:
            flash(msg, "warning")
            return redirect(request.url)
            
        user.password = generate_password_hash(new_pass, method='scrypt')
        user.reset_token = None
        user.reset_token_expiry = None
        db.session.commit()
        flash("Пароль успішно змінено!", "success")
        return redirect(url_for('login'))
        
    return render_template('reset_password.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
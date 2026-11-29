import os
import uuid
import time
import secrets
import hmac
import hashlib
from decimal import Decimal
from functools import wraps

import mysql.connector
from dotenv import load_dotenv
from flask import (
    Flask, jsonify, render_template, request,
    redirect, url_for, session
)
from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("SECRET_KEY missing in environment")

# Render terminates HTTPS at its trusted reverse proxy.
CLOUD_MODE = os.getenv("RENDER", "").lower() == "true" or os.getenv("APP_ENV", "").lower() == "production"
if CLOUD_MODE:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1)

app.config["SESSION_COOKIE_SECURE"] = CLOUD_MODE
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
csrf = CSRFProtect(app)

@app.after_request
def prevent_private_cache(response):
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store, private"
    return response


@app.errorhandler(CSRFError)
def csrf_error(error):
    return "Security token missing or expired. Go back, refresh the page and try again.", 400



# ==========================================
# DATABASE CONNECTION
# ==========================================

def get_db_connection():
    config = {
        "host": os.getenv("DB_HOST", "localhost"),
        "port": int(os.getenv("DB_PORT", "3306")),
        "user": os.getenv("DB_USER"),
        "password": os.getenv("DB_PASSWORD"),
        "database": os.getenv("DB_NAME"),
        "connection_timeout": 10,
    }
    ca_path = os.getenv("DB_SSL_CA", "").strip()
    if CLOUD_MODE or ca_path:
        if not ca_path or not os.path.isfile(ca_path):
            raise RuntimeError("DB_SSL_CA must point to a valid CA certificate file")
        config.update(
            ssl_disabled=False,
            ssl_ca=ca_path,
            ssl_verify_cert=True,
            ssl_verify_identity=True,
        )
    return mysql.connector.connect(**config)


# ==========================================
# ADMIN AUTHENTICATION
# ==========================================

def roles_required(*roles):
    def decorate(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            if 'user_id' not in session:
                return redirect(url_for('login'))
            with get_db_connection() as conn:
                with conn.cursor(dictionary=True) as cur:
                    cur.execute("SELECT u.role,u.is_active,u.store_id,u.full_name,u.password_hash,s.store_id AS valid_store, s.store_name FROM users u LEFT JOIN stores s ON s.store_id=u.store_id WHERE u.user_id=%s", (session['user_id'],))
                    account = cur.fetchone()
            if not account or not account['is_active'] or account['role'] not in ('admin','manager','staff') or (account['role'] != 'admin' and not account['valid_store']) or not secrets.compare_digest(session.get('auth_proof',''), recovery_proof(account['password_hash'])):
                session.clear()
                return redirect(url_for('login'))
            session.update(role=account['role'], store_id=account['store_id'], name=account['full_name'], store_name=account['store_name'])
            if account['role'] not in roles:
                return 'Access denied', 403
            return function(*args, **kwargs)
        return wrapper
    return decorate

admin_required = roles_required('admin')
manager_required = roles_required('admin','manager')
login_required = roles_required('admin','manager','staff')

def scoped_store():
    return None if session['role'] == 'admin' else session['store_id']


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():

    return redirect(url_for("login"))


# ==========================================
# LOGIN
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET" and session.get("user_id"):
        session.clear()

    error = None

    if request.method == "POST":

        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        connection = None
        cursor = None

        try:

            connection = get_db_connection()
            cursor = connection.cursor(dictionary=True)

            cursor.execute("""
                SELECT user_id, full_name, email,
                       password_hash, role, is_active, store_id
                FROM users
                WHERE email = %s
                LIMIT 1
            """, (email,))

            user = cursor.fetchone()

            if (
                user
                and user["role"] in ("admin", "manager", "staff")
                and (user["role"] == "admin" or user["store_id"] is not None)
                and user["is_active"]
                and check_password_hash(
                    user["password_hash"], password
                )
            ):

                cursor.execute("UPDATE users SET last_login=NOW() WHERE user_id=%s", (user['user_id'],))
                activity(cursor, user['user_id'], user['store_id'], 'LOGIN', 'Successful login')
                connection.commit()
                session.clear()

                session["user_id"] = user["user_id"]
                session["name"] = user["full_name"]
                session["role"] = user["role"]
                session["store_id"] = user["store_id"]
                session["auth_proof"] = recovery_proof(user["password_hash"])

                return redirect(url_for("dashboard"))

            session["login_failures"] = min(2, session.get("login_failures", 0) + 1)
            error = "Invalid email or password"

        except mysql.connector.Error:

            app.logger.exception("Login database error")

            error = "Database error. Please try again."

        finally:

            if cursor:
                cursor.close()

            if connection and connection.is_connected():
                connection.close()

    return render_template("login.html", error=error, show_forgot=session.get("login_failures", 0) >= 2, reset_success=session.pop("reset_success", False))


# PASSWORD RECOVERY
@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if session.get('role') == 'admin':
        return redirect(url_for('dashboard'))
    if session.get('login_failures', 0) < 2:
        return redirect(url_for('login'))
    error = None
    question = None
    email = request.form.get('email', '').strip()
    if request.method == 'POST':
        connection = cursor = None
        try:
            connection = get_db_connection()
            cursor = connection.cursor(dictionary=True)
            cursor.execute('SELECT user_id, password_hash, security_question, security_answer_hash, recovery_failed_attempts, recovery_locked_until > NOW() AS locked FROM users WHERE email=%s AND role=%s AND is_active=1 FOR UPDATE', (email, 'admin'))
            user = cursor.fetchone()
            question = 'What is your name?'
            if user and user['security_question']:
                question = user['security_question']
            if request.form.get('action') == 'verify':
                answer = request.form.get('answer', '').strip().casefold()
                if user and user['locked']:
                    error = 'Recovery temporarily locked. Try again later.'
                elif user and user['security_answer_hash'] and len(answer) <= 512 and check_password_hash(user['security_answer_hash'], answer):
                    cursor.execute('UPDATE users SET recovery_failed_attempts=0, recovery_locked_until=NULL WHERE user_id=%s', (user['user_id'],))
                    connection.commit()
                    session['recovery_user'] = user['user_id']
                    session['recovery_until'] = time.time() + 300
                    session['recovery_proof'] = recovery_proof(user['security_answer_hash'] + user['password_hash'])
                    return redirect(url_for('reset_password'))
                else:
                    if user:
                        attempts = user['recovery_failed_attempts'] % 5 + 1
                        cursor.execute('UPDATE users SET recovery_failed_attempts=%s, recovery_locked_until=IF(%s>=5, DATE_ADD(NOW(), INTERVAL 15 MINUTE), NULL) WHERE user_id=%s', (attempts, attempts, user['user_id']))
                        connection.commit()
                    error = 'Invalid email or security answer.'
        except mysql.connector.Error:
            app.logger.exception('Recovery error')
            error = 'Database error. Please try again.'
        finally:
            if cursor: cursor.close()
            if connection and connection.is_connected(): connection.close()
    return render_template('forgot_password.html', error=error, question=question, email=email)


def recovery_proof(value):
    return hmac.new(app.secret_key.encode(), value.encode(), hashlib.sha256).hexdigest()


@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    if session.get('role') == 'admin':
        return redirect(url_for('dashboard'))
    if not session.get('recovery_user') or time.time() > session.get('recovery_until', 0):
        return redirect(url_for('forgot_password'))
    error = None
    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')
        if not 8 <= len(password) <= 128 or password != confirm:
            error = 'Use 8 to 128 characters and matching passwords.'
        else:
            connection = cursor = None
            try:
                connection = get_db_connection()
                cursor = connection.cursor(dictionary=True)
                cursor.execute('SELECT password_hash, security_answer_hash FROM users WHERE user_id=%s AND role=%s AND is_active=1 FOR UPDATE', (session['recovery_user'], 'admin'))
                user = cursor.fetchone()
                if not user or not user['security_answer_hash'] or not secrets.compare_digest(session.get('recovery_proof', ''), recovery_proof(user['security_answer_hash'] + user['password_hash'])):
                    session.clear()
                    return redirect(url_for('login'))
                cursor.execute('UPDATE users SET password_hash=%s, recovery_failed_attempts=0, recovery_locked_until=NULL WHERE user_id=%s', (generate_password_hash(password), session['recovery_user']))
                connection.commit()
                session.clear()
                session['reset_success'] = True
                return redirect(url_for('login'))
            except mysql.connector.Error:
                app.logger.exception('Password reset error')
                error = 'Database error. Please try again.'
            finally:
                if cursor: cursor.close()
                if connection and connection.is_connected(): connection.close()
    return render_template('reset_password.html', error=error)


# ==========================================
# ADMIN DASHBOARD
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT COUNT(*) AS total FROM products WHERE (%s IS NULL OR product_id IN (SELECT product_id FROM inventory WHERE store_id=%s))
        """, (scoped_store(),scoped_store()))

        total_products = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(*) AS total FROM stores WHERE (%s IS NULL OR store_id=%s)
        """, (scoped_store(),scoped_store()))

        total_stores = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COALESCE(SUM(quantity), 0) AS total
            FROM inventory WHERE (%s IS NULL OR store_id=%s)
        """, (scoped_store(),scoped_store()))

        total_stock = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM inventory i
            JOIN products p
                ON i.product_id = p.product_id
            WHERE i.quantity <= p.reorder_level AND (%s IS NULL OR i.store_id=%s)
        """, (scoped_store(),scoped_store()))

        low_stock = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT
                p.product_name,
                p.sku,
                s.store_name,
                i.quantity,
                p.reorder_level
            FROM inventory i
            JOIN products p
                ON i.product_id = p.product_id
            JOIN stores s
                ON i.store_id = s.store_id
            WHERE (%s IS NULL OR i.store_id=%s) ORDER BY i.quantity ASC
        """, (scoped_store(),scoped_store()))

        inventory_items = cursor.fetchall()

        business = None
        if session.get('role') in ('admin','manager'):
            scope = (scoped_store(), scoped_store())
            business = {}
            cursor.execute("SELECT COALESCE(SUM(sa.total_amount),0) gross, COALESCE(SUM(sa.total_profit),0) profit FROM sales sa WHERE (%s IS NULL OR sa.store_id=%s)", scope)
            business.update(cursor.fetchone())
            cursor.execute("SELECT COALESCE(SUM(sr.refund_amount),0) refunds, COALESCE(SUM(sr.profit_reversal),0) reversal FROM sales_returns sr JOIN sale_items si ON si.sale_item_id=sr.sale_item_id JOIN sales sa ON sa.sale_id=si.sale_id WHERE (%s IS NULL OR sa.store_id=%s)", scope)
            business.update(cursor.fetchone())
            business['net'] = business['gross'] - business['refunds']
            business['net_profit'] = business['profit'] - business['reversal']
            cursor.execute("SELECT COALESCE(SUM(i.quantity*p.price),0) retail_value, COALESCE(SUM(i.quantity*p.cost_price),0) cost_value, COALESCE(SUM(i.quantity=0),0) out_count, COALESCE(SUM(i.quantity>3*p.reorder_level AND p.reorder_level>0),0) excess_review FROM inventory i JOIN products p ON p.product_id=i.product_id WHERE (%s IS NULL OR i.store_id=%s)", scope)
            business.update(cursor.fetchone())
            cursor.execute("SELECT COALESCE(SUM(CASE WHEN status='Received' THEN total_amount ELSE 0 END),0) purchase_value, COALESCE(SUM(status='Pending'),0) pending_orders, COUNT(DISTINCT supplier_id) supplier_count FROM purchase_orders WHERE (%s IS NULL OR store_id=%s)", scope)
            business.update(cursor.fetchone())
            cursor.execute("SELECT status, COUNT(*) total FROM stock_transfers WHERE (%s IS NULL OR source_store_id=%s OR destination_store_id=%s) GROUP BY status", (scoped_store(),)*3)
            business['transfers'] = cursor.fetchall()
        return render_template(
            "dashboard.html",
            name=session.get("name"),
            total_products=total_products,
            total_stores=total_stores,
            total_stock=total_stock,
            low_stock=low_stock,
            inventory_items=inventory_items, business=business
        )

    except mysql.connector.Error:

        app.logger.exception("Dashboard database error")

        return "Unable to load dashboard data", 500

    finally:

        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# ==========================================
# PRODUCT LIST
# ==========================================

@app.route("/products")
@login_required
def products():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT product_id, product_name,
                   category, sku, price, unit, is_active
            FROM products
            WHERE (%s IS NULL OR product_id IN (SELECT product_id FROM inventory WHERE store_id=%s)) ORDER BY product_id ASC
        """, (scoped_store(),scoped_store()))

        data = cursor.fetchall()

        for product in data:
            product["price"] = float(product["price"])

        return render_template(
            "products.html",
            products=data
        )

    except mysql.connector.Error:

        app.logger.exception("Products database error")

        return jsonify({"error": "Database error"}), 500

    finally:

        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# ==========================================
# ADD PRODUCT
# ==========================================

@app.route("/products/add", methods=["GET", "POST"])
@admin_required
def add_product():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        if request.method == "POST":

            product_name = request.form.get(
                "product_name", ""
            ).strip()

            category = request.form.get(
                "category", ""
            ).strip()

            sku = request.form.get(
                "sku", ""
            ).strip()

            price = float(
                request.form.get("price", "")
            )

            cost_price = float(
                request.form.get("cost_price", "")
            )

            reorder_level = int(
                request.form.get("reorder_level", "10")
            )

            store_id = int(
                request.form.get("store_id", "")
            )

            quantity = int(
                request.form.get("quantity", "0")
            )

            unit = request.form.get('unit', 'Piece').strip()
            cursor.execute('SELECT unit_name FROM product_units WHERE unit_name=%s', (unit,))
            if not cursor.fetchone():
                return 'Invalid unit', 400
            if category:
                cursor.execute('INSERT IGNORE INTO categories (category_name) VALUES (%s)', (category,))
            if not product_name or not sku:

                return "Product Name and SKU are required", 400

            if (
                price < 0
                or cost_price < 0
                or reorder_level < 0
                or quantity < 0
                or store_id <= 0
            ):

                return "Invalid product values", 400

            cursor.execute("""
                SELECT store_id
                FROM stores
                WHERE store_id = %s
            """, (store_id,))

            if not cursor.fetchone():

                return "Invalid store selected", 400

            cursor.execute("""
                INSERT INTO products
                (
                    product_name,
                    category,
                    sku,
                    price,
                    cost_price,
                    reorder_level, unit
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """, (
                product_name,
                category,
                sku,
                price,
                cost_price,
                reorder_level, unit
            ))

            product_id = cursor.lastrowid

            cursor.execute("""
                INSERT INTO inventory
                (store_id, product_id, quantity)
                VALUES (%s, %s, %s)
            """, (
                store_id,
                product_id,
                quantity
            ))

            connection.commit()

            return redirect(url_for("dashboard"))

        # Dynamic Store Dropdown

        cursor.execute("""
            SELECT store_id, store_name
            FROM stores
            ORDER BY store_name ASC
        """)

        store_data = cursor.fetchall()

        cursor.execute("SELECT unit_name FROM product_units ORDER BY unit_name")
        units = cursor.fetchall()
        return render_template(
            "add_product.html",
            units=units, stores=store_data
        )

    except (ValueError, OverflowError):

        return "Please enter valid numeric values", 400

    except mysql.connector.IntegrityError:

        if connection:
            connection.rollback()

        return "Duplicate SKU or invalid related record", 409

    except mysql.connector.Error:

        if connection:
            connection.rollback()

        app.logger.exception("Add product database error")

        return "Database error", 500

    finally:

        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# ==========================================
# EDIT AND UPDATE PRODUCT
# ==========================================

@app.route(
    "/products/edit/<int:product_id>",
    methods=["GET", "POST"]
)
@admin_required
def edit_product(product_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT * FROM products
            WHERE product_id = %s
        """, (product_id,))

        product = cursor.fetchone()

        if not product:

            return "Product not found", 404

        if request.method == "POST":

            product_name = request.form.get(
                "product_name", ""
            ).strip()

            category = request.form.get(
                "category", ""
            ).strip()

            sku = request.form.get(
                "sku", ""
            ).strip()

            price = float(
                request.form.get("price", "")
            )

            cost_price = float(
                request.form.get("cost_price", "")
            )

            reorder_level = int(
                request.form.get("reorder_level", "10")
            )

            unit = request.form.get('unit', 'Piece').strip()
            cursor.execute('SELECT unit_name FROM product_units WHERE unit_name=%s', (unit,))
            if not cursor.fetchone():
                return 'Invalid unit', 400
            if category:
                cursor.execute('INSERT IGNORE INTO categories (category_name) VALUES (%s)', (category,))
            if not product_name or not sku:

                return "Product Name and SKU are required", 400

            if (
                price < 0
                or cost_price < 0
                or reorder_level < 0
            ):

                return "Values cannot be negative", 400

            cursor.execute("""
                UPDATE products
                SET product_name = %s,
                    category = %s,
                    sku = %s,
                    price = %s,
                    cost_price = %s,
                    reorder_level = %s, unit = %s
                WHERE product_id = %s
            """, (
                product_name,
                category,
                sku,
                price,
                cost_price,
                reorder_level, unit,
                product_id
            ))

            connection.commit()

            return redirect(url_for("products"))

        cursor.execute("SELECT unit_name FROM product_units ORDER BY unit_name")
        units = cursor.fetchall()
        return render_template(
            "edit_product.html",
            units=units, product=product
        )

    except (ValueError, OverflowError):

        return "Please enter valid values", 400

    except mysql.connector.IntegrityError:

        if connection:
            connection.rollback()

        return "SKU already exists", 409

    except mysql.connector.Error:

        if connection:
            connection.rollback()

        app.logger.exception("Edit product error")

        return "Database error", 500

    finally:

        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# ==========================================
# DELETE PRODUCT
# ==========================================

@app.route(
    "/products/delete/<int:product_id>",
    methods=["POST"]
)
@admin_required
def delete_product(product_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute("""
            DELETE FROM products
            WHERE product_id = %s
        """, (product_id,))

        if cursor.rowcount == 0:

            connection.rollback()

            return "Product not found", 404

        connection.commit()

        return redirect(url_for("products"))

    except mysql.connector.IntegrityError:

        if connection:
            connection.rollback()

        return (
            "Cannot delete product. "
            "It is linked to inventory or other records.",
            409
        )

    except mysql.connector.Error:

        if connection:
            connection.rollback()

        app.logger.exception("Delete product error")

        return "Database error", 500

    finally:

        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# ==========================================
# STORE MANAGEMENT
# ==========================================

@app.route("/stores")
@admin_required
def stores():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT store_id,
                   store_name,
                   location,
                   phone,
                   created_at
            FROM stores
            ORDER BY store_id ASC
        """)

        store_data = cursor.fetchall()

        return render_template(
            "stores.html",
            stores=store_data
        )

    except mysql.connector.Error:

        app.logger.exception("Store database error")

        return "Unable to load stores", 500

    finally:

        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# ==========================================
# ADD NEW STORE
# ==========================================

@app.route("/stores/add", methods=["GET", "POST"])
@admin_required
def add_store():

    if request.method == "POST":

        store_name = request.form.get(
            "store_name", ""
        ).strip()

        location = request.form.get(
            "location", ""
        ).strip()

        phone = request.form.get(
            "phone", ""
        ).strip()

        if not store_name or not location:

            return "Store Name and Location are required", 400

        if len(store_name) > 100 or len(location) > 150:

            return "Store details are too long", 400

        if phone and (
            not phone.isdigit() or len(phone) != 10
        ):

            return "Enter a valid 10-digit phone number", 400

        connection = None
        cursor = None

        try:

            connection = get_db_connection()
            cursor = connection.cursor(buffered=True)

            cursor.execute("""
                SELECT store_id
                FROM stores
                WHERE store_name = %s
                AND location = %s
            """, (
                store_name,
                location
            ))

            if cursor.fetchone():

                return "This store already exists", 409

            cursor.execute("""
                INSERT INTO stores
                (store_name, location, phone)
                VALUES (%s, %s, %s)
            """, (
                store_name,
                location,
                phone
            ))

            connection.commit()

            return redirect(url_for("stores"))

        except mysql.connector.Error:

            if connection:
                connection.rollback()

            app.logger.exception("Add store error")

            return "Database error", 500

        finally:

            if cursor:
                cursor.close()

            if connection and connection.is_connected():
                connection.close()

    return render_template("add_store.html")


# ==========================================
# INVENTORY MANAGEMENT
# ==========================================

@app.route("/inventory")
@login_required
def inventory():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                i.inventory_id,
                p.product_name,
                p.sku,
                p.category,
                s.store_name,
                i.quantity,
                p.reorder_level,
                i.last_updated, p.unit, p.is_active, i.quantity*p.price AS retail_value
            FROM inventory i
            JOIN products p
                ON i.product_id = p.product_id
            JOIN stores s
                ON i.store_id = s.store_id
            WHERE (%s IS NULL OR i.store_id=%s) ORDER BY i.quantity ASC
        """, (scoped_store(),scoped_store()))

        inventory_data = cursor.fetchall()

        return render_template(
            "inventory.html",
            inventory_items=inventory_data
        )

    except mysql.connector.Error:

        app.logger.exception("Inventory error")

        return "Unable to load inventory", 500

    finally:

        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# ==========================================
# STOCK MANAGEMENT
# ==========================================
@app.route(
    "/inventory/stock/<int:inventory_id>",
    methods=["GET", "POST"]
)
@manager_required
def manage_stock(inventory_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        connection.start_transaction()

        cursor.execute("""
            SELECT
                i.inventory_id,
                i.quantity,
                p.product_name,
                p.sku,
                s.store_name
            FROM inventory i
            JOIN products p
                ON i.product_id = p.product_id
            JOIN stores s
                ON i.store_id = s.store_id
            WHERE i.inventory_id = %s AND (%s IS NULL OR i.store_id=%s)
            FOR UPDATE
        """, (inventory_id,scoped_store(),scoped_store()))

        item = cursor.fetchone()

        if not item:

            return "Inventory record not found", 404

        if request.method == "POST":

            movement_type = request.form.get(
                "movement_type", ""
            )

            quantity = int(
                request.form.get("quantity", "0")
            )

            reason = request.form.get(
                "reason", ""
            ).strip()

            if movement_type not in ["IN", "OUT"]:

                return "Invalid movement type", 400

            if quantity <= 0:

                return "Quantity must be greater than zero", 400

            if len(reason) > 255:

                return "Reason is too long", 400

            previous_stock = item["quantity"]

            if movement_type == "IN":

                new_stock = previous_stock + quantity

            else:

                if quantity > previous_stock:

                    return "Insufficient stock available", 400

                new_stock = previous_stock - quantity

            if new_stock > 2147483647:

                return "Stock quantity is too large", 400

            cursor.execute("""
                UPDATE inventory
                SET quantity = %s
                WHERE inventory_id = %s
            """, (
                new_stock,
                inventory_id
            ))

            cursor.execute("""
                INSERT INTO stock_movements
                (
                    inventory_id,
                    movement_type,
                    quantity,
                    previous_stock,
                    new_stock,
                    reason,
                    user_id
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """, (
                inventory_id,
                movement_type,
                quantity,
                previous_stock,
                new_stock,
                reason,
                session["user_id"]
            ))

            connection.commit()

            return redirect(url_for("inventory"))

        connection.rollback()

        return render_template(
            "manage_stock.html",
            item=item
        )

    except (ValueError, OverflowError):

        return "Please enter a valid quantity", 400

    except mysql.connector.Error:

        app.logger.exception("Stock movement error")

        return "Unable to update stock", 500

    finally:

        if connection and connection.is_connected():

            if connection.in_transaction:
                connection.rollback()

        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# STOCK MOVEMENT HISTORY
@app.route("/inventory/history")
@login_required
def stock_history():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                sm.movement_id,
                p.product_name,
                p.sku,
                s.store_name,
                sm.movement_type,
                sm.quantity,
                sm.previous_stock,
                sm.new_stock,
                sm.reason,
                u.full_name,
                sm.created_at
            FROM stock_movements sm
            JOIN inventory i
                ON sm.inventory_id = i.inventory_id
            JOIN products p
                ON i.product_id = p.product_id
            JOIN stores s
                ON i.store_id = s.store_id
            JOIN users u
                ON sm.user_id = u.user_id
            WHERE (%s IS NULL OR i.store_id=%s) ORDER BY sm.movement_id DESC
        """, (scoped_store(),scoped_store()))

        history = cursor.fetchall()

        return render_template(
            "stock_history.html",
            history=history
        )

    except mysql.connector.Error:

        app.logger.exception("Stock history error")

        return "Unable to load stock history", 500

    finally:

        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()     


# SALES AND BILLING
@app.route('/sales')
@login_required
def sales():
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute('''SELECT sa.*, s.store_name, u.full_name
            FROM sales sa JOIN stores s ON sa.store_id=s.store_id
            JOIN users u ON sa.user_id=u.user_id WHERE (%s IS NULL OR sa.store_id=%s) ORDER BY sa.sale_id DESC''', (scoped_store(),scoped_store()))
        return render_template('sales.html', sales=cursor.fetchall())
    finally:
        cursor.close()
        connection.close()


@app.route('/sales/add', methods=['GET', 'POST'])
@login_required
def add_sale():
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        if request.method == 'GET':
            cursor.execute('SELECT store_id, store_name FROM stores WHERE (%s IS NULL OR store_id=%s) ORDER BY store_name', (scoped_store(),scoped_store()))
            stores_data = cursor.fetchall()
            cursor.execute('''SELECT i.store_id, i.product_id, i.quantity,
                p.product_name, p.sku, p.price FROM inventory i
                JOIN products p ON i.product_id=p.product_id WHERE i.quantity>0 AND p.is_active=1 AND (%s IS NULL OR i.store_id=%s)''', (scoped_store(),scoped_store()))
            items = cursor.fetchall()
            for item in items:
                item['price'] = float(item['price'])
            return render_template('add_sale.html', stores=stores_data, items=items)
        store_id = int(request.form.get('store_id', '0'))
        if scoped_store() is not None and store_id != scoped_store():
            return 'Access denied', 403
        customer = request.form.get('customer_name', '').strip()
        payment = request.form.get('payment_method', 'Cash')
        ids = request.form.getlist('product_id')
        quantities = request.form.getlist('quantity')
        if store_id <= 0 or len(customer)>100 or payment not in ('Cash','UPI','Card') or not ids or len(ids)!=len(quantities):
            return 'Invalid sale details', 400
        requested = {}
        for pid, qty in zip(ids, quantities):
            pid, qty = int(pid), int(qty)
            if pid <= 0 or qty <= 0:
                return 'Invalid product or quantity', 400
            requested[pid] = requested.get(pid, 0) + qty
        connection.start_transaction()
        cursor.execute('SELECT store_id FROM stores WHERE store_id=%s', (store_id,))
        if not cursor.fetchone():
            return 'Invalid store', 400
        lines = []
        total = Decimal('0.00')
        profit = Decimal('0.00')
        for pid, qty in sorted(requested.items()):
            cursor.execute('''SELECT i.inventory_id, i.quantity, p.price, p.cost_price
                FROM inventory i JOIN products p ON i.product_id=p.product_id
                WHERE i.store_id=%s AND i.product_id=%s AND p.is_active=1 FOR UPDATE''', (store_id,pid))
            item = cursor.fetchone()
            if not item or qty > item['quantity']:
                return 'Insufficient stock or invalid product for selected store', 400
            subtotal = item['price'] * qty
            line_profit = (item['price'] - item['cost_price']) * qty
            total += subtotal
            profit += line_profit
            lines.append((pid, qty, item, subtotal, line_profit))
        invoice = 'INV-' + uuid.uuid4().hex.upper()
        cursor.execute('''INSERT INTO sales (invoice_number,store_id,user_id,customer_name,total_amount,total_profit,payment_method)
            VALUES (%s,%s,%s,%s,%s,%s,%s)''', (invoice,store_id,session['user_id'],customer,total,profit,payment))
        sale_id = cursor.lastrowid
        for pid, qty, item, subtotal, line_profit in lines:
            cursor.execute('''INSERT INTO sale_items (sale_id,product_id,quantity,unit_price,cost_price,subtotal,profit)
                VALUES (%s,%s,%s,%s,%s,%s,%s)''', (sale_id,pid,qty,item['price'],item['cost_price'],subtotal,line_profit))
            new_stock = item['quantity'] - qty
            cursor.execute('UPDATE inventory SET quantity=%s WHERE inventory_id=%s', (new_stock,item['inventory_id']))
            cursor.execute('''INSERT INTO stock_movements (inventory_id,movement_type,quantity,previous_stock,new_stock,reason,user_id)
                VALUES (%s,'OUT',%s,%s,%s,%s,%s)''', (item['inventory_id'],qty,item['quantity'],new_stock,'Sale '+invoice,session['user_id']))
        connection.commit()
        return redirect(url_for('sale_invoice', sale_id=sale_id))
    except (ValueError, OverflowError):
        return 'Invalid numeric values', 400
    except mysql.connector.Error:
        app.logger.exception('Sale error')
        return 'Unable to save or load sale', 500
    finally:
        if connection.in_transaction:
            connection.rollback()
        cursor.close()
        connection.close()


@app.route('/sales/invoice/<int:sale_id>')
@login_required
def sale_invoice(sale_id):
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute('''SELECT sa.*, s.store_name, u.full_name FROM sales sa
            JOIN stores s ON sa.store_id=s.store_id JOIN users u ON sa.user_id=u.user_id
            WHERE sa.sale_id=%s AND (%s IS NULL OR sa.store_id=%s)''', (sale_id,scoped_store(),scoped_store()))
        sale = cursor.fetchone()
        if not sale:
            return 'Invoice not found', 404
        cursor.execute('''SELECT si.*, p.product_name, p.sku FROM sale_items si
            JOIN products p ON si.product_id=p.product_id WHERE si.sale_id=%s ORDER BY si.sale_item_id''', (sale_id,))
        return render_template('sale_invoice.html', sale=sale, items=cursor.fetchall())
    finally:
        cursor.close()
        connection.close()


# SALES FORECASTING (DEMO DATA)
@app.route('/forecasting')
@manager_required
def forecasting():
    from forecasting import generate_forecast

    connection = None
    cursor = None
    result = None
    error = None
    selected = None
    inventory_id = request.args.get('inventory_id', type=int)
    days = request.args.get('days', 7, type=int)
    if days not in (7, 15, 30):
        days = 7

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute("""
            SELECT i.inventory_id, i.product_id, i.store_id,
                   i.quantity, p.product_name, p.reorder_level,
                   s.store_name
            FROM inventory i
            JOIN products p ON p.product_id = i.product_id
            JOIN stores s ON s.store_id = i.store_id
            WHERE (%s IS NULL OR i.store_id=%s) ORDER BY s.store_name, p.product_name
        """, (scoped_store(),scoped_store()))
        items = cursor.fetchall()
        if inventory_id is not None:
            selected = next((item for item in items
                             if item['inventory_id'] == inventory_id), None)
            if selected is None:
                error = 'Invalid product or store selection.'
            else:
                cursor.execute("""
                    SELECT sales_date, units_sold
                    FROM demo_sales_history
                    WHERE product_id = %s AND store_id = %s
                    ORDER BY sales_date
                """, (selected['product_id'], selected['store_id']))
                history = cursor.fetchall()
                result = generate_forecast(history, days)
                if result is None:
                    error = 'At least 14 days of demo sales data are required.'
                else:
                    stock = int(selected['quantity'])
                    demand = result['total_demand']
                    result['current_stock'] = stock
                    result['stock_shortage'] = max(0, demand - stock)
                    result['recommended_restock'] = max(
                        0, demand + int(selected['reorder_level']) - stock
                    )
                    result['data_source'] = 'Synthetic demo sales history'
        return render_template(
            'forecasting.html', items=items, selected=selected,
            inventory_id=inventory_id, days=days, result=result, error=error
        )
    except mysql.connector.Error:
        app.logger.exception('Forecasting database error')
        return 'Unable to load forecasting data', 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


# REPORTS AND ANALYTICS
import csv
import io
from datetime import date
from flask import Response


def report_filters():
    start = request.args.get('start_date', '').strip()
    end = request.args.get('end_date', '').strip()
    store = request.args.get('store_id', '').strip()
    clauses, params = [], []
    if scoped_store() is not None:
        if store and store != str(scoped_store()):
            raise ValueError('Invalid store')
        store = str(scoped_store())
    if start:
        date.fromisoformat(start)
        clauses.append('sa.sale_date >= %s')
        params.append(start)
    if end:
        date.fromisoformat(end)
        clauses.append('sa.sale_date < DATE_ADD(%s, INTERVAL 1 DAY)')
        params.append(end)
    if start and end and start > end:
        raise ValueError('Start date must not exceed end date')
    if store:
        if int(store) <= 0:
            raise ValueError('Invalid store')
        clauses.append('sa.store_id = %s')
        params.append(int(store))
    return (' WHERE ' + ' AND '.join(clauses) if clauses else '', tuple(params), start, end, store)


@app.route('/reports')
@manager_required
def reports():
    connection = cursor = None
    try:
        where, params, start, end, store = report_filters()
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute('SELECT store_id, store_name FROM stores WHERE (%s IS NULL OR store_id=%s) ORDER BY store_name', (scoped_store(),scoped_store()))
        stores_data = cursor.fetchall()
        cursor.execute('SELECT COUNT(*) AS total_invoices, COALESCE(SUM(sa.total_amount),0) AS gross_revenue, COALESCE(SUM(rt.refund),0) AS refunds, COALESCE(SUM(sa.total_amount-COALESCE(rt.refund,0)),0) AS total_revenue, COALESCE(SUM(sa.total_profit-COALESCE(rt.reversal,0)),0) AS total_profit FROM sales sa LEFT JOIN (SELECT si.sale_id, SUM(sr.refund_amount) refund, SUM(sr.profit_reversal) reversal FROM sales_returns sr JOIN sale_items si ON si.sale_item_id=sr.sale_item_id GROUP BY si.sale_id) rt ON rt.sale_id=sa.sale_id' + where, params)
        summary = cursor.fetchone()
        cursor.execute('SELECT DATE(sa.sale_date) AS sale_day, COUNT(*) AS invoices, SUM(sa.total_amount-COALESCE(rt.refund,0)) AS revenue, SUM(sa.total_profit-COALESCE(rt.reversal,0)) AS profit FROM sales sa LEFT JOIN (SELECT si.sale_id, SUM(sr.refund_amount) refund, SUM(sr.profit_reversal) reversal FROM sales_returns sr JOIN sale_items si ON si.sale_item_id=sr.sale_item_id GROUP BY si.sale_id) rt ON rt.sale_id=sa.sale_id' + where + ' GROUP BY DATE(sa.sale_date) ORDER BY sale_day', params)
        daily = cursor.fetchall()
        cursor.execute('SELECT s.store_name, COUNT(*) AS invoices, SUM(sa.total_amount-COALESCE(rt.refund,0)) AS revenue, SUM(sa.total_profit-COALESCE(rt.reversal,0)) AS profit FROM sales sa JOIN stores s ON s.store_id=sa.store_id LEFT JOIN (SELECT si.sale_id, SUM(sr.refund_amount) refund, SUM(sr.profit_reversal) reversal FROM sales_returns sr JOIN sale_items si ON si.sale_item_id=sr.sale_item_id GROUP BY si.sale_id) rt ON rt.sale_id=sa.sale_id' + where + ' GROUP BY s.store_id, s.store_name ORDER BY revenue DESC', params)
        store_report = cursor.fetchall()
        cursor.execute('SELECT p.product_name, p.sku, SUM(si.quantity-COALESCE(rt.qty,0)) AS units_sold, SUM(si.subtotal-COALESCE(rt.refund,0)) AS revenue, SUM(si.profit-COALESCE(rt.reversal,0)) AS profit FROM sale_items si JOIN sales sa ON sa.sale_id=si.sale_id JOIN products p ON p.product_id=si.product_id LEFT JOIN (SELECT sale_item_id, SUM(quantity) qty, SUM(refund_amount) refund, SUM(profit_reversal) reversal FROM sales_returns GROUP BY sale_item_id) rt ON rt.sale_item_id=si.sale_item_id' + where + ' GROUP BY p.product_id, p.product_name, p.sku ORDER BY units_sold DESC, p.product_id LIMIT 10', params)
        top_products = cursor.fetchall()
        chart = {'labels': [str(r['sale_day']) for r in daily], 'revenue': [float(r['revenue']) for r in daily], 'profit': [float(r['profit']) for r in daily]}
        return render_template('reports.html', summary=summary, daily=daily, store_report=store_report, top_products=top_products, stores=stores_data, start_date=start, end_date=end, store_id=store, chart=chart)
    except ValueError:
        return 'Invalid report filters. Check dates and store.', 400
    except mysql.connector.Error:
        app.logger.exception('Reports database error')
        return 'Unable to load reports', 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


@app.route('/reports/download')
@manager_required
def download_report():
    connection = cursor = None
    try:
        where, params, _, _, _ = report_filters()
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute('SELECT sa.invoice_number, sa.sale_date, s.store_name, sa.payment_method, sa.total_amount, COALESCE(rt.refund,0) AS refund, sa.total_amount-COALESCE(rt.refund,0) AS net_revenue, sa.total_profit-COALESCE(rt.reversal,0) AS net_profit FROM sales sa JOIN stores s ON s.store_id=sa.store_id LEFT JOIN (SELECT si.sale_id, SUM(sr.refund_amount) refund, SUM(sr.profit_reversal) reversal FROM sales_returns sr JOIN sale_items si ON si.sale_item_id=sr.sale_item_id GROUP BY si.sale_id) rt ON rt.sale_id=sa.sale_id' + where + ' ORDER BY sa.sale_date DESC, sa.sale_id DESC', params)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['Invoice', 'Date', 'Store', 'Payment', 'Gross Revenue', 'Returns', 'Net Revenue', 'Return-adjusted Gross Profit'])
        for row in cursor:
            name = row['store_name']
            if name and name.lstrip().startswith(('=', '+', '-', '@', '\t', '\r', '\n')):
                name = "'" + name
            writer.writerow([row['invoice_number'], row['sale_date'], name, row['payment_method'], row['total_amount'], row['refund'], row['net_revenue'], row['net_profit']])
        return Response('\ufeff' + output.getvalue(), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename=sales_report.csv'})
    except ValueError:
        return 'Invalid report filters. Check dates and store.', 400
    except mysql.connector.Error:
        app.logger.exception('Report download error')
        return 'Unable to download report', 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()



def activity(cursor, user_id, store_id, kind, description):
    cursor.execute("INSERT INTO user_activity_logs (user_id,store_id,activity_type,description,ip_address) VALUES (%s,%s,%s,%s,%s)", (user_id,store_id,kind,description,request.remote_addr))

@app.route('/users')
@admin_required
def users():
    with get_db_connection() as conn:
        with conn.cursor(dictionary=True) as cur:
            cur.execute("SELECT u.user_id,u.full_name,u.email,u.role,u.is_active,u.last_login,s.store_name FROM users u LEFT JOIN stores s ON s.store_id=u.store_id ORDER BY u.user_id")
            return render_template('users.html', users=cur.fetchall())

@app.route('/users/add', methods=['GET','POST'])
@app.route('/users/<int:user_id>/edit', methods=['GET','POST'])
@admin_required
def user_form(user_id=None):
    error = None
    with get_db_connection() as conn:
        with conn.cursor(dictionary=True) as cur:
            cur.execute('SELECT store_id,store_name FROM stores ORDER BY store_name')
            stores = cur.fetchall()
            user = None
            if user_id is not None:
                cur.execute('SELECT user_id,full_name,email,role,store_id,is_active FROM users WHERE user_id=%s', (user_id,))
                user = cur.fetchone()
                if not user: return 'User not found',404
                if user['role']=='admin': return 'Administrator accounts cannot be edited here',403
            if request.method=='POST':
                name=request.form.get('full_name','').strip()
                email=request.form.get('email','').strip().lower()
                role=request.form.get('role','')
                store=request.form.get('store_id',type=int)
                password=request.form.get('password','')
                if not name or len(name)>100 or len(email)>100 or '@' not in email or role not in ('manager','staff') or store not in [x['store_id'] for x in stores] or ((not user_id or password) and not 8<=len(password)<=128):
                    error='Enter valid details, a store and a password of 8–128 characters.'
                else:
                    try:
                        if user_id:
                            cur.execute('UPDATE users SET full_name=%s,email=%s,role=%s,store_id=%s WHERE user_id=%s AND role<>%s',(name,email,role,store,user_id,'admin'))
                            if password:
                                cur.execute('UPDATE users SET password_hash=%s WHERE user_id=%s AND role<>%s',(generate_password_hash(password),user_id,'admin'))
                        else:
                            cur.execute('INSERT INTO users (full_name,email,role,store_id,password_hash,created_by) VALUES (%s,%s,%s,%s,%s,%s)',(name,email,role,store,generate_password_hash(password),session['user_id']))
                            user_id=cur.lastrowid
                        activity(cur,session['user_id'],store,'USER_SAVE',f'Saved account #{user_id}')
                        conn.commit()
                        return redirect(url_for('users'))
                    except mysql.connector.IntegrityError:
                        conn.rollback(); error='Email already exists or invalid store.'
            return render_template('user_form.html', user=user, stores=stores,error=error)

@app.route('/users/<int:user_id>/toggle',methods=['POST'])
@admin_required
def toggle_user(user_id):
    with get_db_connection() as conn:
        with conn.cursor(dictionary=True) as cur:
            cur.execute('UPDATE users SET is_active=1-is_active WHERE user_id=%s AND role<>%s',(user_id,'admin'))
            if not cur.rowcount: return 'Account not found or protected',403
            activity(cur,session['user_id'],None,'USER_STATUS',f'Changed status of account #{user_id}')
            conn.commit()
    return redirect(url_for('users'))

@app.route('/users/activity')
@admin_required
def user_activity():
    with get_db_connection() as conn:
        with conn.cursor(dictionary=True) as cur:
            cur.execute('SELECT a.*,u.full_name FROM user_activity_logs a LEFT JOIN users u ON u.user_id=a.user_id ORDER BY a.activity_id DESC LIMIT 200')
            return render_template('user_activity.html', logs=cur.fetchall())

@app.route('/products/<int:product_id>/status', methods=['POST'])
@admin_required
def product_status(product_id):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute('UPDATE products SET is_active=1-is_active WHERE product_id=%s', (product_id,))
            conn.commit()
    return redirect(url_for('products'))

@app.route('/catalog', methods=['GET','POST'])
@admin_required
def catalog():
    with get_db_connection() as conn:
        with conn.cursor(dictionary=True) as cur:
            if request.method == 'POST':
                kind=request.form.get('kind')
                name=request.form.get('name','').strip()
                if kind not in ('category','unit') or not name or len(name)>(100 if kind=='category' else 30):
                    return 'Invalid catalog entry',400
                if kind=='category':
                    cur.execute('INSERT IGNORE INTO categories (category_name) VALUES (%s)',(name,))
                else:
                    cur.execute('INSERT IGNORE INTO product_units (unit_name) VALUES (%s)',(name,))
                conn.commit()
                return redirect(url_for('catalog'))
            cur.execute('SELECT category_name FROM categories ORDER BY category_name')
            categories=cur.fetchall()
            cur.execute('SELECT unit_name FROM product_units ORDER BY unit_name')
            return render_template('catalog.html',categories=categories,units=cur.fetchall())

@app.route('/inventory/assign', methods=['GET','POST'])
@admin_required
def assign_inventory():
    with get_db_connection() as conn:
        with conn.cursor(dictionary=True) as cur:
            if request.method=='POST':
                pid=request.form.get('product_id',type=int)
                sid=request.form.get('store_id',type=int)
                cur.execute('SELECT product_id FROM products WHERE product_id=%s AND is_active=1',(pid,))
                if not cur.fetchone(): return 'Invalid product',400
                cur.execute('SELECT store_id FROM stores WHERE store_id=%s',(sid,))
                if not cur.fetchone(): return 'Invalid store',400
                try:
                    cur.execute('INSERT INTO inventory (store_id,product_id,quantity) VALUES (%s,%s,0)',(sid,pid))
                    conn.commit()
                except mysql.connector.IntegrityError:
                    conn.rollback()
                    return 'Product already assigned to this store',409
                return redirect(url_for('inventory'))
            cur.execute('SELECT product_id,product_name,sku FROM products WHERE is_active=1 ORDER BY product_name')
            products=cur.fetchall()
            cur.execute('SELECT store_id,store_name FROM stores ORDER BY store_name')
            return render_template('assign_inventory.html',products=products,stores=cur.fetchall())

# LOGOUT
@app.route("/logout", methods=["POST"])
@login_required
def logout():
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            activity(cur,session['user_id'],session.get('store_id'),'LOGOUT','Successful logout')
            conn.commit()
    session.clear()

    return redirect(url_for("login"))


# ==========================================
# RUN FLASK APPLICATION
# ==========================================

@app.route('/suppliers', methods=['GET','POST'])
@manager_required
def suppliers():
    with get_db_connection() as conn:
        with conn.cursor(dictionary=True) as cur:
            if request.method == 'POST':
                if session['role'] != 'admin': return 'Access denied',403
                name=request.form.get('supplier_name','').strip()
                lead=request.form.get('lead_time_days',type=int)
                fields=[request.form.get(k,'').strip() for k in ('contact_person','phone','email','address')]
                if not name or len(name)>150 or lead is None or not 0<=lead<=365 or any(len(v)>n for v,n in zip(fields,(100,20,100,255))): return 'Invalid supplier details',400
                sid=request.form.get('supplier_id',type=int)
                if sid:
                    cur.execute('UPDATE suppliers SET supplier_name=%s,contact_person=%s,phone=%s,email=%s,address=%s,lead_time_days=%s WHERE supplier_id=%s',(name,*fields,lead,sid))
                else:
                    cur.execute('INSERT INTO suppliers (supplier_name,contact_person,phone,email,address,lead_time_days) VALUES (%s,%s,%s,%s,%s,%s)',(name,*fields,lead))
                conn.commit()
                return redirect(url_for('suppliers'))
            cur.execute('SELECT * FROM suppliers ORDER BY supplier_name')
            return render_template('suppliers.html', suppliers=cur.fetchall())

@app.route('/purchases', methods=['GET','POST'])
@manager_required
def purchases():
    with get_db_connection() as conn:
        with conn.cursor(dictionary=True) as cur:
            if request.method=='POST':
                sid=request.form.get('supplier_id',type=int); store=request.form.get('store_id',type=int); pid=request.form.get('product_id',type=int); qty=request.form.get('quantity',type=int)
                if scoped_store() is not None and store!=scoped_store(): return 'Access denied',403
                try:
                    cost=Decimal(request.form.get('unit_cost',''))
                    expected=request.form.get('expected_date') or None
                    if expected: expected=date.fromisoformat(expected)
                    if not all((sid,store,pid,qty)) or not 0<qty<=2147483647 or not cost.is_finite() or not 0<=cost<=Decimal('99999999.99') or cost!=cost.quantize(Decimal('.01')) or cost*qty>Decimal('9999999999.99') or (expected and expected<date.today()): raise ValueError()
                except (ValueError,ArithmeticError): return 'Invalid purchase details',400
                cur.execute('SELECT supplier_id FROM suppliers WHERE supplier_id=%s AND is_active=1',(sid,))
                if not cur.fetchone(): return 'Invalid supplier',400
                cur.execute('SELECT product_id FROM products WHERE product_id=%s AND is_active=1',(pid,))
                if not cur.fetchone(): return 'Invalid product',400
                cur.execute('SELECT store_id FROM stores WHERE store_id=%s',(store,))
                if not cur.fetchone(): return 'Invalid store',400
                notes=request.form.get('notes','').strip()
                if len(notes)>500: return 'Notes too long',400
                cur.execute('INSERT INTO purchase_orders (purchase_number,supplier_id,store_id,user_id,order_date,expected_date,total_amount,notes) VALUES (%s,%s,%s,%s,CURDATE(),%s,%s,%s)',('PO-'+uuid.uuid4().hex.upper(),sid,store,session['user_id'],expected,cost*qty,notes))
                order=cur.lastrowid
                cur.execute('INSERT INTO purchase_items (purchase_id,product_id,quantity,unit_cost,subtotal) VALUES (%s,%s,%s,%s,%s)',(order,pid,qty,cost,cost*qty))
                conn.commit(); return redirect(url_for('purchases'))
            cur.execute('SELECT po.*,s.store_name,su.supplier_name FROM purchase_orders po JOIN stores s ON s.store_id=po.store_id JOIN suppliers su ON su.supplier_id=po.supplier_id WHERE (%s IS NULL OR po.store_id=%s) ORDER BY po.purchase_id DESC',(scoped_store(),scoped_store())); orders=cur.fetchall()
            cur.execute('SELECT supplier_id,supplier_name FROM suppliers WHERE is_active=1 ORDER BY supplier_name'); suppliers_data=cur.fetchall()
            cur.execute('SELECT store_id,store_name FROM stores WHERE (%s IS NULL OR store_id=%s)',(scoped_store(),scoped_store())); stores_data=cur.fetchall()
            cur.execute('SELECT product_id,product_name FROM products WHERE is_active=1 ORDER BY product_name'); products_data=cur.fetchall()
            return render_template('purchases.html',orders=orders,suppliers=suppliers_data,stores=stores_data,products=products_data)

@app.route('/purchases/<int:purchase_id>',methods=['GET','POST'])
@manager_required
def purchase_detail(purchase_id):
    conn=get_db_connection(); cur=conn.cursor(dictionary=True)
    try:
        conn.start_transaction()
        cur.execute('SELECT * FROM purchase_orders WHERE purchase_id=%s AND (%s IS NULL OR store_id=%s) FOR UPDATE',(purchase_id,scoped_store(),scoped_store())); order=cur.fetchone()
        if not order: return 'Purchase order not found',404
        cur.execute('SELECT pi.*,p.product_name FROM purchase_items pi JOIN products p ON p.product_id=pi.product_id WHERE purchase_id=%s ORDER BY pi.product_id',(purchase_id,)); items=cur.fetchall()
        if request.method=='POST':
            action=request.form.get('action')
            if order['status']!='Pending': return 'Order already processed',409
            if action=='receive':
                if not items: return 'Empty order',400
                for item in items:
                    qty=item['quantity']; pid=item['product_id']
                    if qty<=0: return 'Invalid order quantity',400
                    cur.execute('INSERT INTO inventory (store_id,product_id,quantity) VALUES (%s,%s,0) ON DUPLICATE KEY UPDATE inventory_id=inventory_id',(order['store_id'],pid))
                    cur.execute('SELECT inventory_id,quantity FROM inventory WHERE store_id=%s AND product_id=%s FOR UPDATE',(order['store_id'],pid)); stock=cur.fetchone(); new=stock['quantity']+qty
                    if new>2147483647: return 'Stock too large',400
                    cur.execute('UPDATE inventory SET quantity=%s WHERE inventory_id=%s',(new,stock['inventory_id']))
                    cur.execute("INSERT INTO stock_movements (inventory_id,movement_type,quantity,previous_stock,new_stock,reason,user_id) VALUES (%s,'IN',%s,%s,%s,%s,%s)",(stock['inventory_id'],qty,stock['quantity'],new,'Purchase '+order['purchase_number'],session['user_id']))
                cur.execute("UPDATE purchase_orders SET status='Received',received_at=NOW() WHERE purchase_id=%s",(purchase_id,))
            elif action=='cancel': cur.execute("UPDATE purchase_orders SET status='Cancelled' WHERE purchase_id=%s",(purchase_id,))
            else: return 'Invalid action',400
            conn.commit(); return redirect(url_for('purchase_detail',purchase_id=purchase_id))
        return render_template('purchase_detail.html',order=order,items=items)
    except mysql.connector.Error:
        app.logger.exception('Purchase error'); return 'Unable to process purchase',500
    finally:
        if conn.in_transaction: conn.rollback()
        cur.close(); conn.close()



def transfer_stock(cur, store, product, delta, reason):
    cur.execute('INSERT INTO inventory (store_id,product_id,quantity) VALUES (%s,%s,0) ON DUPLICATE KEY UPDATE inventory_id=inventory_id',(store,product))
    cur.execute('SELECT inventory_id,quantity FROM inventory WHERE store_id=%s AND product_id=%s FOR UPDATE',(store,product))
    row=cur.fetchone(); new=row['quantity']+delta
    if not 0<=new<=2147483647: raise ValueError('Insufficient stock or stock limit exceeded')
    cur.execute('UPDATE inventory SET quantity=%s WHERE inventory_id=%s',(new,row['inventory_id']))
    cur.execute('INSERT INTO stock_movements (inventory_id,movement_type,quantity,previous_stock,new_stock,reason,user_id) VALUES (%s,%s,%s,%s,%s,%s,%s)',(row['inventory_id'],'IN' if delta>0 else 'OUT',abs(delta),row['quantity'],new,reason,session['user_id']))

@app.route('/transfers', methods=['GET','POST'])
@manager_required
def transfers():
    scope=scoped_store(); conn=get_db_connection(); cur=conn.cursor(dictionary=True)
    try:
        if request.method=='POST':
            src,dst,pid,qty=[request.form.get(k,type=int) for k in ('source','destination','product','quantity')]
            if not all((src,dst,pid,qty)) or src==dst or not 0<qty<=2147483647 or (scope is not None and src!=scope): return 'Invalid transfer',400
            cur.execute('SELECT store_id FROM stores WHERE store_id IN (%s,%s)',(src,dst))
            if len(cur.fetchall())!=2: return 'Invalid stores',400
            cur.execute('SELECT product_id FROM products WHERE product_id=%s AND is_active=1',(pid,))
            if not cur.fetchone(): return 'Invalid product',400
            cur.execute('INSERT INTO stock_transfers (transfer_number,source_store_id,destination_store_id,product_id,quantity,requested_by) VALUES (%s,%s,%s,%s,%s,%s)',('TR-'+uuid.uuid4().hex,src,dst,pid,qty,session['user_id']))
            conn.commit(); return redirect(url_for('transfers'))
        cur.execute('SELECT t.*,a.store_name AS source_name,b.store_name AS destination_name,p.product_name FROM stock_transfers t JOIN stores a ON a.store_id=t.source_store_id JOIN stores b ON b.store_id=t.destination_store_id JOIN products p ON p.product_id=t.product_id WHERE (%s IS NULL OR t.source_store_id=%s OR t.destination_store_id=%s) ORDER BY transfer_id DESC',(scope,scope,scope)); rows=cur.fetchall()
        cur.execute('SELECT store_id,store_name FROM stores'); stores=cur.fetchall()
        cur.execute('SELECT product_id,product_name FROM products WHERE is_active=1'); products=cur.fetchall()
        return render_template('transfers.html',rows=rows,stores=stores,products=products,scope=scope)
    finally:
        if conn.in_transaction: conn.rollback()
        cur.close(); conn.close()

@app.post('/transfers/<int:tid>')
@manager_required
def transfer_action(tid):
    scope=scoped_store(); conn=get_db_connection(); cur=conn.cursor(dictionary=True)
    try:
        conn.start_transaction(); cur.execute('SELECT * FROM stock_transfers WHERE transfer_id=%s FOR UPDATE',(tid,)); t=cur.fetchone()
        if not t or (scope is not None and scope not in (t['source_store_id'],t['destination_store_id'])): return 'Not found',404
        action=request.form.get('action'); status=t['status']; uid=session['user_id']
        if action=='approve' and status=='Requested' and scope is None:
            cur.execute("UPDATE stock_transfers SET status='Approved',approved_by=%s,approved_at=NOW() WHERE transfer_id=%s",(uid,tid))
        elif action=='dispatch' and status=='Approved' and scope in (None,t['source_store_id']):
            transfer_stock(cur,t['source_store_id'],t['product_id'],-t['quantity'],'Transfer '+t['transfer_number']); cur.execute("UPDATE stock_transfers SET status='Dispatched',dispatched_by=%s,dispatched_at=NOW() WHERE transfer_id=%s",(uid,tid))
        elif action=='receive' and status=='Dispatched' and scope in (None,t['destination_store_id']):
            transfer_stock(cur,t['destination_store_id'],t['product_id'],t['quantity'],'Transfer '+t['transfer_number']); cur.execute("UPDATE stock_transfers SET status='Received',received_by=%s,received_at=NOW() WHERE transfer_id=%s",(uid,tid))
        elif action=='cancel' and status in ('Requested','Approved') and scope is None:
            cur.execute("UPDATE stock_transfers SET status='Cancelled' WHERE transfer_id=%s",(tid,))
        else: return 'Action not permitted',409
        conn.commit(); return redirect(url_for('transfers'))
    except ValueError as e: return str(e),400
    finally:
        if conn.in_transaction: conn.rollback()
        cur.close(); conn.close()

@app.route('/returns',methods=['GET','POST'])
@manager_required
def sales_returns():
    scope=scoped_store(); conn=get_db_connection(); cur=conn.cursor(dictionary=True)
    try:
        if request.method=='POST':
            iid=request.form.get('item',type=int); qty=request.form.get('quantity',type=int); reason=request.form.get('reason','').strip()
            if not iid or not qty or qty<=0 or not reason or len(reason)>255: return 'Invalid return',400
            conn.start_transaction(); cur.execute('SELECT si.*,s.store_id FROM sale_items si JOIN sales s ON s.sale_id=si.sale_id WHERE si.sale_item_id=%s AND (%s IS NULL OR s.store_id=%s) FOR UPDATE',(iid,scope,scope)); item=cur.fetchone()
            if not item: return 'Invoice item not found',404
            cur.execute('SELECT COALESCE(SUM(quantity),0) AS returned FROM sales_returns WHERE sale_item_id=%s',(iid,)); returned=cur.fetchone()['returned']
            if qty>item['quantity']-returned: return 'Return exceeds remaining sold quantity',400
            number='RT-'+uuid.uuid4().hex
            transfer_stock(cur,item['store_id'],item['product_id'],qty,'Return '+number)
            cur.execute('INSERT INTO sales_returns (return_number,sale_item_id,quantity,refund_amount,profit_reversal,reason,user_id) VALUES (%s,%s,%s,%s,%s,%s,%s)',(number,iid,qty,item['unit_price']*qty,(item['unit_price']-item['cost_price'])*qty,reason,session['user_id']))
            conn.commit(); return redirect(url_for('sales_returns'))
        cur.execute('SELECT si.sale_item_id,si.quantity,s.invoice_number,p.product_name,si.quantity-COALESCE((SELECT SUM(r.quantity) FROM sales_returns r WHERE r.sale_item_id=si.sale_item_id),0) AS remaining FROM sale_items si JOIN sales s ON s.sale_id=si.sale_id JOIN products p ON p.product_id=si.product_id WHERE (%s IS NULL OR s.store_id=%s) ORDER BY si.sale_item_id DESC',(scope,scope)); items=cur.fetchall()
        cur.execute('SELECT r.*,s.invoice_number,p.product_name FROM sales_returns r JOIN sale_items si ON si.sale_item_id=r.sale_item_id JOIN sales s ON s.sale_id=si.sale_id JOIN products p ON p.product_id=si.product_id WHERE (%s IS NULL OR s.store_id=%s) ORDER BY return_id DESC',(scope,scope)); rows=cur.fetchall()
        return render_template('returns.html',items=items,rows=rows)
    except ValueError as e: return str(e),400
    finally:
        if conn.in_transaction: conn.rollback()
        cur.close(); conn.close()



@app.route('/recommendations')
@manager_required
def recommendations():
    import math
    from collections import defaultdict
    from statistics import stdev
    from datetime import timedelta
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        scope = scoped_store()
        cursor.execute("""SELECT i.inventory_id,i.product_id,i.store_id,i.quantity,p.product_name,p.reorder_level,s.store_name
            FROM inventory i JOIN products p ON p.product_id=i.product_id JOIN stores s ON s.store_id=i.store_id
            WHERE p.is_active=1 AND (%s IS NULL OR i.store_id=%s) ORDER BY s.store_name,p.product_name""", (scope,scope))
        rows=cursor.fetchall()
        cursor.execute("""SELECT po.store_id,pi.product_id,SUM(pi.quantity) AS qty FROM purchase_orders po JOIN purchase_items pi ON pi.purchase_id=po.purchase_id WHERE po.status='Pending' AND (%s IS NULL OR po.store_id=%s) GROUP BY po.store_id,pi.product_id""", (scope,scope))
        pending={(r['store_id'],r['product_id']):int(r['qty']) for r in cursor.fetchall()}
        cursor.execute("""SELECT pi.product_id,po.store_id,MIN(s.lead_time_days) AS lead_days FROM purchase_items pi JOIN purchase_orders po ON po.purchase_id=pi.purchase_id JOIN suppliers s ON s.supplier_id=po.supplier_id WHERE s.is_active=1 AND po.status<>'Cancelled' AND (%s IS NULL OR po.store_id=%s) GROUP BY pi.product_id,po.store_id""", (scope,scope))
        leads={(r['store_id'],r['product_id']):max(1,int(r['lead_days'])) for r in cursor.fetchall()}
        cursor.execute("""SELECT store_id,product_id,sales_date,units_sold FROM demo_sales_history WHERE (%s IS NULL OR store_id=%s) ORDER BY sales_date""", (scope,scope))
        history=defaultdict(list)
        for r in cursor.fetchall():
            history[(r['store_id'],r['product_id'])].append((r['sales_date'],int(r['units_sold'])))
        for r in rows:
            key=(r['store_id'],r['product_id']); h=history[key][-30:]; lead=leads.get(key,7)
            r.update(lead=lead,lead_source='Supplier history' if key in leads else 'Default assumption',pending=pending.get(key,0),transfer=None)
            valid=len(h)>=14 and all(v>=0 for _,v in h) and all(h[j][0]-h[j-1][0]==timedelta(days=1) for j in range(1,len(h)))
            if valid:
                values=[v for _,v in h]; mean=sum(values[-7:])/7
                r['demand']=math.ceil(mean*lead); r['safety']=math.ceil(1.65*stdev(values)*math.sqrt(lead)); r['method']='7-day moving average (demo)'
                r['reorder']=r['demand']+r['safety']
            else:
                r['demand']=None; r['safety']=None; r['reorder']=int(r['reorder_level']); r['method']='Fixed threshold fallback'
            r['purchase']=max(0,r['reorder']-int(r['quantity'])-r['pending'])
            r['alert']='Out of stock' if r['quantity']==0 else 'Low stock' if r['quantity']<=r['reorder'] else 'Overstock review' if valid and r['quantity']>max(1,2*r['reorder']) else 'Healthy'
        if scope is None:
            for r in rows:
                if r['purchase']>0:
                    donors=[d for d in rows if d['product_id']==r['product_id'] and d['store_id']!=r['store_id'] and d['quantity']>d['reorder']]
                    if donors:
                        d=max(donors,key=lambda x:x['quantity']-x['reorder']); r['transfer']=(d['store_name'],min(r['purchase'],d['quantity']-d['reorder']))
        return render_template('recommendations.html', rows=rows)
    finally:
        cursor.close(); connection.close()

@app.route('/research')
@manager_required
def research():
    from research import simulate
    from datetime import timedelta
    from flask import Response
    import io
    conn=get_db_connection(); cur=conn.cursor(dictionary=True)
    result=None; error=None; dates=[]
    selected_id=request.args.get('inventory_id',type=int)
    try:
        scope=scoped_store()
        cur.execute('''SELECT i.inventory_id,i.product_id,i.store_id,p.product_name,p.reorder_level,s.store_name FROM inventory i JOIN products p ON p.product_id=i.product_id JOIN stores s ON s.store_id=i.store_id WHERE (%s IS NULL OR i.store_id=%s) ORDER BY s.store_name,p.product_name''',(scope,scope))
        items=cur.fetchall()
        if selected_id is not None:
            selected=next((r for r in items if r['inventory_id']==selected_id),None)
            if selected is None: return 'Invalid inventory selection',404
            cur.execute('SELECT sales_date,units_sold FROM demo_sales_history WHERE product_id=%s AND store_id=%s ORDER BY sales_date',(selected['product_id'],selected['store_id']))
            history=cur.fetchall()
            try:
                if any(history[j]['sales_date']-history[j-1]['sales_date']!=timedelta(days=1) for j in range(1,len(history))): raise ValueError('Daily history has gaps.')
                lead=request.args.get('lead',7,type=int); initial=request.args.get('initial',30,type=int); cost=request.args.get('cost',1.0,type=float)
                if not 1<=lead<=30 or not 0<=initial<=100000 or not 0<=cost<=10000: raise ValueError('Invalid simulation assumptions.')
                result=simulate([r['units_sold'] for r in history],initial,int(selected['reorder_level']),lead,cost)
                dates=[str(r['sales_date']) for r in history[-result['days']:]]
                if request.args.get('download')=='1':
                    output=io.StringIO(); writer=csv.writer(output)
                    writer.writerow(['Synthetic demo simulation','Inventory ID',selected_id,'Model',result['model'],'Days',result['days'],'Initial stock',initial,'Lead days',lead,'Holding cost per unit/day',cost,'Demand',result['demand'],'Fixed reorder',result['reorder']])
                    writer.writerow(['Policy','Stockout days','Average closing stock','Holding cost INR','Fill rate percent','Ordered units','Pending units'])
                    for r in result['rows']: writer.writerow([r[k] for k in ('policy','stockouts','average','holding','fill','purchased','pending')])
                    return Response(output.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=research_results.csv'})
            except ValueError as exc: error=str(exc)
        return render_template('research.html',items=items,selected_id=selected_id,result=result,error=error,dates=dates)
    finally:
        cur.close(); conn.close()


if __name__ == "__main__":

    app.run(debug=False, port=5050)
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

def admin_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            return "Access denied", 403

        return function(*args, **kwargs)

    return wrapper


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

    if request.method == "GET" and session.get("role") == "admin":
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
                       password_hash, role
                FROM users
                WHERE email = %s
                LIMIT 1
            """, (email,))

            user = cursor.fetchone()

            if (
                user
                and user["role"] == "admin"
                and check_password_hash(
                    user["password_hash"], password
                )
            ):

                session.clear()

                session["user_id"] = user["user_id"]
                session["name"] = user["full_name"]
                session["role"] = user["role"]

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
            cursor.execute('SELECT user_id, password_hash, security_question, security_answer_hash, recovery_failed_attempts, recovery_locked_until > NOW() AS locked FROM users WHERE email=%s AND role=%s FOR UPDATE', (email, 'admin'))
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
                cursor.execute('SELECT password_hash, security_answer_hash FROM users WHERE user_id=%s AND role=%s FOR UPDATE', (session['recovery_user'], 'admin'))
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
@admin_required
def dashboard():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT COUNT(*) AS total FROM products
        """)

        total_products = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(*) AS total FROM stores
        """)

        total_stores = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COALESCE(SUM(quantity), 0) AS total
            FROM inventory
        """)

        total_stock = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM inventory i
            JOIN products p
                ON i.product_id = p.product_id
            WHERE i.quantity <= p.reorder_level
        """)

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
            ORDER BY i.quantity ASC
        """)

        inventory_items = cursor.fetchall()

        return render_template(
            "dashboard.html",
            name=session.get("name"),
            total_products=total_products,
            total_stores=total_stores,
            total_stock=total_stock,
            low_stock=low_stock,
            inventory_items=inventory_items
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
@admin_required
def products():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT product_id, product_name,
                   category, sku, price
            FROM products
            ORDER BY product_id ASC
        """)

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
                    reorder_level
                )
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (
                product_name,
                category,
                sku,
                price,
                cost_price,
                reorder_level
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

        return render_template(
            "add_product.html",
            stores=store_data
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
                    reorder_level = %s
                WHERE product_id = %s
            """, (
                product_name,
                category,
                sku,
                price,
                cost_price,
                reorder_level,
                product_id
            ))

            connection.commit()

            return redirect(url_for("products"))

        return render_template(
            "edit_product.html",
            product=product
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
@admin_required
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
                i.last_updated
            FROM inventory i
            JOIN products p
                ON i.product_id = p.product_id
            JOIN stores s
                ON i.store_id = s.store_id
            ORDER BY i.quantity ASC
        """)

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
@admin_required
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
            WHERE i.inventory_id = %s
            FOR UPDATE
        """, (inventory_id,))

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
@admin_required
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
            ORDER BY sm.movement_id DESC
        """)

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
@admin_required
def sales():
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute('''SELECT sa.*, s.store_name, u.full_name
            FROM sales sa JOIN stores s ON sa.store_id=s.store_id
            JOIN users u ON sa.user_id=u.user_id ORDER BY sa.sale_id DESC''')
        return render_template('sales.html', sales=cursor.fetchall())
    finally:
        cursor.close()
        connection.close()


@app.route('/sales/add', methods=['GET', 'POST'])
@admin_required
def add_sale():
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        if request.method == 'GET':
            cursor.execute('SELECT store_id, store_name FROM stores ORDER BY store_name')
            stores_data = cursor.fetchall()
            cursor.execute('''SELECT i.store_id, i.product_id, i.quantity,
                p.product_name, p.sku, p.price FROM inventory i
                JOIN products p ON i.product_id=p.product_id WHERE i.quantity>0''')
            items = cursor.fetchall()
            for item in items:
                item['price'] = float(item['price'])
            return render_template('add_sale.html', stores=stores_data, items=items)
        store_id = int(request.form.get('store_id', '0'))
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
                WHERE i.store_id=%s AND i.product_id=%s FOR UPDATE''', (store_id,pid))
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
@admin_required
def sale_invoice(sale_id):
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute('''SELECT sa.*, s.store_name, u.full_name FROM sales sa
            JOIN stores s ON sa.store_id=s.store_id JOIN users u ON sa.user_id=u.user_id
            WHERE sa.sale_id=%s''', (sale_id,))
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
@admin_required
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
            ORDER BY s.store_name, p.product_name
        """)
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
@admin_required
def reports():
    connection = cursor = None
    try:
        where, params, start, end, store = report_filters()
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute('SELECT store_id, store_name FROM stores ORDER BY store_name')
        stores_data = cursor.fetchall()
        cursor.execute('SELECT COUNT(*) AS total_invoices, COALESCE(SUM(sa.total_amount),0) AS total_revenue, COALESCE(SUM(sa.total_profit),0) AS total_profit FROM sales sa' + where, params)
        summary = cursor.fetchone()
        cursor.execute('SELECT DATE(sa.sale_date) AS sale_day, COUNT(*) AS invoices, SUM(sa.total_amount) AS revenue, SUM(sa.total_profit) AS profit FROM sales sa' + where + ' GROUP BY DATE(sa.sale_date) ORDER BY sale_day', params)
        daily = cursor.fetchall()
        cursor.execute('SELECT s.store_name, COUNT(*) AS invoices, SUM(sa.total_amount) AS revenue, SUM(sa.total_profit) AS profit FROM sales sa JOIN stores s ON s.store_id=sa.store_id' + where + ' GROUP BY s.store_id, s.store_name ORDER BY revenue DESC', params)
        store_report = cursor.fetchall()
        cursor.execute('SELECT p.product_name, p.sku, SUM(si.quantity) AS units_sold, SUM(si.subtotal) AS revenue, SUM(si.profit) AS profit FROM sale_items si JOIN sales sa ON sa.sale_id=si.sale_id JOIN products p ON p.product_id=si.product_id' + where + ' GROUP BY p.product_id, p.product_name, p.sku ORDER BY units_sold DESC, p.product_id LIMIT 10', params)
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
@admin_required
def download_report():
    connection = cursor = None
    try:
        where, params, _, _, _ = report_filters()
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute('SELECT sa.invoice_number, sa.sale_date, s.store_name, sa.payment_method, sa.total_amount, sa.total_profit FROM sales sa JOIN stores s ON s.store_id=sa.store_id' + where + ' ORDER BY sa.sale_date DESC, sa.sale_id DESC', params)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['Invoice', 'Date', 'Store', 'Payment', 'Revenue', 'Gross Profit'])
        for row in cursor:
            name = row['store_name']
            if name and name.lstrip().startswith(('=', '+', '-', '@', '\t', '\r', '\n')):
                name = "'" + name
            writer.writerow([row['invoice_number'], row['sale_date'], name, row['payment_method'], row['total_amount'], row['total_profit']])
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


# LOGOUT
@app.route("/logout", methods=["POST"])
@admin_required
def logout():

    session.clear()

    return redirect(url_for("login"))


# ==========================================
# RUN FLASK APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(debug=False, port=5050)
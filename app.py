from flask import Flask, render_template, request, redirect, url_for, flash, session, g
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps

# Initialize Flask App
app = Flask(__name__)

# Security Configuration
app.config['SECRET_KEY'] = 'your_super_secret_key_needs_to_be_complex'
# Database Configuration
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///record.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)


# --- Decorator for Authentication ---
def login_required(f):
    """Decorator to protect routes that require a logged-in user."""

    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)

    return decorated_function


# --- User Loading for Templates (CRITICAL FIX) ---
@app.before_request
def load_logged_in_user():
    """Load the user object into Flask's 'g' object before every request."""
    user_id = session.get('user_id')

    if user_id is None:
        g.user = None
    else:
        # Use db.session.get to safely retrieve the user by ID
        g.user = db.session.get(User, user_id)

    # --- Database Models ---


class User(db.Model):
    """Database model for storing user credentials."""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))
    loans = db.relationship('Loan', backref='owner', lazy='dynamic')

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Loan(db.Model):
    """
    Database model for storing individual loan records.
    Linked to a specific User via user_id.
    """
    id = db.Column(db.Integer, primary_key=True)
    borrower_name = db.Column(db.String(100), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    due_date = db.Column(db.Date, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_paid = db.Column(db.Boolean, default=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

    def __repr__(self):
        return f'<Loan {self.id} - {self.borrower_name}>'


# --- Authentication Routes ---

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Handles user registration."""
    if g.user:
        return redirect(url_for('index'))  # Redirect if already logged in

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        if not username or not password:
            flash('Username and password are required.', 'danger')
            return redirect(url_for('register'))

        if User.query.filter_by(username=username).first():
            flash('Username already taken.', 'danger')
            return redirect(url_for('register'))

        new_user = User(username=username)
        new_user.set_password(password)

        db.session.add(new_user)
        db.session.commit()

        flash('Registration successful! Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('registration.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Handles user login."""
    if g.user:
        return redirect(url_for('index'))  # Redirect if already logged in

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()

        if user and user.check_password(password):
            session['user_id'] = user.id
            flash(f'Logged in as {user.username}.', 'success')
            return redirect(url_for('index'))
        else:
            flash('Invalid username or password.', 'danger')
            return redirect(url_for('login'))

    return render_template('login.html')


@app.route('/logout', methods=['POST'])  # Logout should be POST for security
def logout():
    """Handles user logout."""
    session.pop('user_id', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


# --- Protected Loan Routes ---

@app.route('/', methods=['GET'])
@login_required
def index():
    """Renders the main page, displaying all recorded loans for the current user."""
    user_id = session['user_id']
    loans = Loan.query.filter_by(user_id=user_id).order_by(Loan.due_date).all()
    return render_template('index.html', loans=loans)


@app.route('/add', methods=['POST'])
@login_required
def add_loan():
    """Handles the creation of a new loan record, linked to the current user."""
    try:
        user_id = session['user_id']
        borrower_name = request.form['borrower_name']
        amount = float(request.form['amount'])
        due_date_str = request.form['due_date']

        due_date = datetime.strptime(due_date_str, '%Y-%m-%d').date()

        new_loan = Loan(
            borrower_name=borrower_name,
            amount=amount,
            due_date=due_date,
            user_id=user_id
        )

        db.session.add(new_loan)
        db.session.commit()
        flash('Loan successfully added!', 'success')

    except ValueError:
        flash("Error: Invalid input for amount or date.", 'danger')
    except Exception as e:
        flash(f"An unexpected error occurred: {e}", 'danger')

    return redirect(url_for('index'))


@app.route('/update/<int:loan_id>', methods=['POST'])
@login_required
def update_loan(loan_id):
    """Toggles the 'is_paid' status of a loan, ensuring it belongs to the current user."""
    user_id = session['user_id']
    loan = Loan.query.filter_by(id=loan_id, user_id=user_id).first_or_404()

    loan.is_paid = not loan.is_paid
    db.session.commit()
    return redirect(url_for('index'))


@app.route('/delete/<int:loan_id>', methods=['POST'])
@login_required
def delete_loan(loan_id):
    """Deletes a specific loan record, ensuring it belongs to the current user."""
    user_id = session['user_id']
    loan = Loan.query.filter_by(id=loan_id, user_id=user_id).first_or_404()

    db.session.delete(loan)
    db.session.commit()
    flash(f"Loan record for {loan.borrower_name} deleted.", 'info')
    return redirect(url_for('index'))


if __name__ == '__main__':
    with app.app_context():
        db.create_all()

    app.run(debug=True)
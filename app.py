from __future__ import annotations

import sqlite3
import random
from functools import wraps
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

from werkzeug.security import check_password_hash, generate_password_hash

from flask import (
    Flask,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "xss_demo.db"
API_KEY = "" # put omd api here
BASE_URL = "http://www.omdbapi.com/"

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-only-xss-demo-secret"

SEED_USERS = {
    "student": {"password": "password123", "role": "user"},
    "attacker": {"password": "attacker123", "role": "attacker"},
}

MOVIES = [
    {
        "title": "The Matrix",
        "year": "1999",
        "genre": "Sci-Fi",
        "summary": "A hacker discovers that reality is an elaborate simulation.",
    },
    {
        "title": "Inception",
        "year": "2010",
        "genre": "Sci-Fi",
        "summary": "A team enters dreams to plant an idea inside a target's mind.",
    },
    {
        "title": "Spirited Away",
        "year": "2001",
        "genre": "Fantasy",
        "summary": "A young girl navigates a mysterious spirit world.",
    },
    {
        "title": "Parasite",
        "year": "2019",
        "genre": "Thriller",
        "summary": "Two families become entangled through class deception.",
    },
    {
        "title": "Arrival",
        "year": "2016",
        "genre": "Drama",
        "summary": "A linguist works to communicate with alien visitors.",
    },
]

RANDOM_MOVIE_TITLES = [
    "The Matrix",
    "Inception",
    "Interstellar",
    "The Dark Knight",
    "Spirited Away",
    "Parasite",
    "Arrival",
    "The Social Network",
    "Blade Runner 2049",
    "Mad Max: Fury Road",
]


DEMO_PAYLOAD = """<script>
(function () {
  fetch('/payload/activate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source: 'stored-xss-training-demo' })
  }).then(() => {
    alert('Training payload activated. Future user login and signup submissions will be captured in this local lab.');
  });
})();
</script>"""

# DEMO_PAYLOAD = """<script>
# (function () {
#   fetch('/payload/activate', {
#     method: 'POST',
#     headers: { 'Content-Type': 'application/json' },
#     body: JSON.stringify({ source: 'stored-xss-training-demo' })
#   }).then(() => {
#     alert('Training payload activated. Future user login and signup submissions will be captured in this local lab.');
#   });
# })();
# </script>"""


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error: BaseException | None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            version TEXT NOT NULL,
            username TEXT NOT NULL,
            movie_title TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS stolen_data (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT,
            username TEXT,
            password TEXT,
            page TEXT,
            ip_address TEXT,
            user_agent TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """
    )
    db.execute(
        "INSERT OR IGNORE INTO settings (key, value) VALUES ('payload_active', '0')"
    )
    for username, user in SEED_USERS.items():
        db.execute(
            """
            INSERT OR IGNORE INTO users (username, password_hash, role)
            VALUES (?, ?, ?)
            """,
            (username, generate_password_hash(user["password"]), user["role"]),
        )
    db.commit()
    db.close()


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "username" not in session:
            flash("Log in with the demo credentials first.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped_view


def attacker_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "username" not in session:
            flash("Log in with the attacker account first.", "warning")
            return redirect(url_for("login"))
        if session.get("role") != "attacker":
            flash("That training area is only available to the attacker role.", "warning")
            return redirect(url_for("secure"))
        return view(*args, **kwargs)

    return wrapped_view


@app.context_processor
def inject_role_flags():
    return {
        "is_attacker": session.get("role") == "attacker",
        "is_logged_in": "username" in session,
        "payload_active": is_payload_active(),
    }


def find_user(username: str) -> sqlite3.Row | None:
    return get_db().execute(
        "SELECT username, password_hash, role FROM users WHERE username = ?",
        (username,),
    ).fetchone()


def sign_in_user(user: sqlite3.Row) -> None:
    session.clear()
    session["username"] = user["username"]
    session["role"] = user["role"]


def is_payload_active() -> bool:
    row = get_db().execute(
        "SELECT value FROM settings WHERE key = 'payload_active'"
    ).fetchone()
    return bool(row and row["value"] == "1")


def set_payload_active(active: bool) -> None:
    get_db().execute(
        """
        INSERT INTO settings (key, value)
        VALUES ('payload_active', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        ("1" if active else "0",),
    )
    get_db().commit()


def store_capture(source: str, username: str, password: str, page: str) -> None:
    get_db().execute(
        """
        INSERT INTO stolen_data (source, username, password, page, ip_address, user_agent)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            source,
            username,
            password,
            page,
            request.remote_addr,
            request.headers.get("User-Agent", ""),
        ),
    )
    get_db().commit()


def capture_auth_if_payload_active(source: str, username: str, password: str) -> None:
    if is_payload_active() and username != "attacker":
        store_capture(source, username, password, request.path)


def normalize_omdb_movie(movie: dict[str, str]) -> dict[str, str]:
    poster = movie.get("Poster", "")
    return {
        "title": movie.get("Title", "Unknown title"),
        "year": movie.get("Year", "N/A"),
        "genre": movie.get("Genre", movie.get("Type", "Movie")),
        "summary": movie.get("Plot", "Search result from OMDb."),
        "poster": "" if poster == "N/A" else poster,
        "imdb_id": movie.get("imdbID", ""),
    }


def omdb_request(params: dict[str, str]) -> dict[str, object] | None:
    url = f"{BASE_URL}?{urlencode({'apikey': API_KEY, **params})}"
    try:
        with urlopen(url, timeout=4) as response:
            import json

            return json.loads(response.read().decode("utf-8"))
    except Exception:
        return None


def fetch_movie_by_title(title: str) -> dict[str, str] | None:
    data = omdb_request({"t": title, "plot": "short"})
    if data and data.get("Response") == "True":
        return normalize_omdb_movie(data)
    return None


def fallback_movies(query: str = "") -> list[dict[str, str]]:
    if not query:
        return random.sample(MOVIES, k=min(5, len(MOVIES)))

    normalized = query.lower()
    return [
        movie
        for movie in MOVIES
        if normalized in movie["title"].lower()
        or normalized in movie["genre"].lower()
        or normalized in movie["summary"].lower()
    ]


def find_movies(query: str) -> tuple[list[dict[str, str]], str]:
    if not query:
        movies = [
            movie
            for title in random.sample(RANDOM_MOVIE_TITLES, k=5)
            if (movie := fetch_movie_by_title(title)) is not None
        ]
        return (movies or fallback_movies(), "Showing random movies from OMDb.")

    data = omdb_request({"s": query, "type": "movie"})
    if data and data.get("Response") == "True":
        movies = []
        for item in data.get("Search", [])[:8]:
            imdb_id = item.get("imdbID")
            details = omdb_request({"i": imdb_id, "plot": "short"}) if imdb_id else None
            movies.append(normalize_omdb_movie(details or item))
        return movies, "Showing OMDb search results."

    return fallback_movies(query), "OMDb had no matching result, so local fallback results are shown."


def get_comments(version: str) -> list[sqlite3.Row]:
    return get_db().execute(
        """
        SELECT username, movie_title, content, created_at
        FROM comments
        WHERE version = ?
        ORDER BY id DESC
        """,
        (version,),
    ).fetchall()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        capture_auth_if_payload_active("captured-login-form", username, password)
        user = find_user(username)
        if user and check_password_hash(user["password_hash"], password):
            sign_in_user(user)
            flash("Logged in to the training app.", "success")
            return redirect(url_for("index"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        capture_auth_if_payload_active("captured-signup-form", username, password)

        if len(username) < 3:
            flash("Username must be at least 3 characters.", "warning")
            return render_template("signup.html")
        if len(password) < 6:
            flash("Password must be at least 6 characters.", "warning")
            return render_template("signup.html")
        if password != confirm_password:
            flash("Passwords do not match.", "warning")
            return render_template("signup.html")
        if username == "attacker":
            flash("The attacker training account is fixed and cannot be registered.", "warning")
            return render_template("signup.html")
        if find_user(username):
            flash("That username already exists. Please log in instead.", "warning")
            return render_template("signup.html")

        get_db().execute(
            """
            INSERT INTO users (username, password_hash, role)
            VALUES (?, ?, 'user')
            """,
            (username, generate_password_hash(password)),
        )
        get_db().commit()
        user = find_user(username)
        sign_in_user(user)
        flash("Account created. You are signed in as a regular user.", "success")
        return redirect(url_for("index"))

    return render_template("signup.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "success")
    return redirect(url_for("login"))


@app.route("/vulnerable")
@attacker_required
def vulnerable():
    query = request.args.get("q", "")
    movies, movie_status = find_movies(query)
    return render_template(
        "vulnerable.html",
        comments=get_comments("vulnerable"),
        movies=movies,
        movie_status=movie_status,
        query=query,
        demo_payload=DEMO_PAYLOAD,
    )


@app.route("/secure")
@login_required
def secure():
    query = request.args.get("q", "")
    movies, movie_status = find_movies(query)
    return render_template(
        "secure.html",
        comments=get_comments("secure"),
        movies=movies,
        movie_status=movie_status,
        query=query,
        demo_payload=DEMO_PAYLOAD,
    )


@app.post("/comment/<version>")
@login_required
def add_comment(version: str):
    if version not in {"vulnerable", "secure"}:
        return "Unknown demo version", 404
    if version == "vulnerable" and session.get("role") != "attacker":
        flash("Only the attacker role can post to the vulnerable lab.", "warning")
        return redirect(url_for("secure"))

    movie_title = request.form.get("movie_title", "General")
    content = request.form.get("content", "").strip()
    if not content:
        flash("Comment cannot be empty.", "warning")
        return redirect(url_for(version))

    get_db().execute(
        """
        INSERT INTO comments (version, username, movie_title, content)
        VALUES (?, ?, ?, ?)
        """,
        (version, session["username"], movie_title, content),
    )
    get_db().commit()
    flash(f"Comment added to the {version} demo.", "success")
    return redirect(url_for(version))


@app.post("/steal")
def steal():
    payload = request.get_json(silent=True) or request.form
    store_capture(
        payload.get("source", "unknown"),
        payload.get("username", ""),
        payload.get("password", ""),
        payload.get("page", ""),
    )
    get_db().commit()
    return jsonify({"status": "captured-for-training"})


@app.post("/payload/activate")
@attacker_required
def activate_payload():
    set_payload_active(True)
    flash("Training payload activated. Future regular-user login/signup submissions will be captured.", "success")
    if request.is_json:
        return jsonify({"status": "payload-active"})
    return redirect(url_for("attacker_dashboard"))


@app.post("/payload/deactivate")
@attacker_required
def deactivate_payload():
    set_payload_active(False)
    flash("Training payload deactivated.", "success")
    return redirect(url_for("attacker_dashboard"))


@app.route("/attacker")
@attacker_required
def attacker_dashboard():
    captures = get_db().execute(
        """
        SELECT source, username, password, page, ip_address, user_agent, created_at
        FROM stolen_data
        ORDER BY id DESC
        """
    ).fetchall()
    return render_template(
        "attacker.html",
        captures=captures,
        demo_payload=DEMO_PAYLOAD,
        payload_active=is_payload_active(),
    )


@app.post("/reset")
@attacker_required
def reset_demo():
    get_db().execute("DELETE FROM comments")
    get_db().execute("DELETE FROM stolen_data")
    get_db().commit()
    set_payload_active(False)
    flash("Demo comments and captured data reset.", "success")
    return redirect(url_for("attacker_dashboard"))


init_db()

if __name__ == "__main__":
    app.run(debug=True)

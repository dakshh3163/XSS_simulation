import app as movie_app
import uuid


def fake_omdb(params):
    if "s" in params:
        return {
            "Response": "True",
            "Search": [
                {
                    "Title": "Inception",
                    "Year": "2010",
                    "Type": "movie",
                    "imdbID": "tt1375666",
                    "Poster": "N/A",
                }
            ],
        }

    if params.get("i") == "tt1375666":
        return {
            "Response": "True",
            "Title": "Inception",
            "Year": "2010",
            "Genre": "Sci-Fi",
            "Plot": "Dream heist.",
            "Poster": "N/A",
            "imdbID": "tt1375666",
        }

    return {
        "Response": "True",
        "Title": params.get("t", "Movie"),
        "Year": "2000",
        "Genre": "Drama",
        "Plot": "Fallback detail.",
        "Poster": "N/A",
    }


movie_app.omdb_request = fake_omdb

with movie_app.app.app_context():
    movie_app.get_db().execute("DELETE FROM stolen_data")
    movie_app.get_db().execute("DELETE FROM comments")
    movie_app.get_db().commit()
    movie_app.set_payload_active(False)

student = movie_app.app.test_client()
attacker = movie_app.app.test_client()
new_user = movie_app.app.test_client()

assert student.post(
    "/login", data={"username": "student", "password": "password123"}
).status_code in (200, 302)
assert attacker.post(
    "/login", data={"username": "attacker", "password": "attacker123"}
).status_code in (200, 302)
signup_name = "user_" + uuid.uuid4().hex[:8]
response = new_user.post(
    "/signup",
    data={
        "username": signup_name,
        "password": "newpass123",
        "confirm_password": "newpass123",
    },
    follow_redirects=True,
)
assert response.status_code == 200
assert b"regular user" in response.data

blocked_signup = movie_app.app.test_client().post(
    "/signup",
    data={
        "username": "attacker",
        "password": "newpass123",
        "confirm_password": "newpass123",
    },
    follow_redirects=True,
)
assert b"attacker training account is fixed" in blocked_signup.data

payload = "<script>alert(1)</script>"

response = student.get("/")
assert b"Attacker Dashboard" not in response.data
assert b"Open Vulnerable Lab" not in response.data

response = new_user.get("/")
assert b"Attacker Dashboard" not in response.data
assert b"Open Vulnerable Lab" not in response.data

response = student.get("/vulnerable?q=Inception")
assert response.status_code == 302

response = student.get("/attacker")
assert response.status_code == 302

response = attacker.get("/")
assert b"Attacker Dashboard" in response.data
assert b"Open Vulnerable Lab" in response.data

response = attacker.post("/payload/activate", follow_redirects=True)
assert b"Active: login and signup submissions are being captured" in response.data

captured_student = movie_app.app.test_client()
response = captured_student.post(
    "/login",
    data={"username": "student", "password": "password123"},
    follow_redirects=True,
)
assert response.status_code == 200

captured_signup_name = "captured_" + uuid.uuid4().hex[:8]
captured_signup = movie_app.app.test_client()
response = captured_signup.post(
    "/signup",
    data={
        "username": captured_signup_name,
        "password": "capture123",
        "confirm_password": "capture123",
    },
    follow_redirects=True,
)
assert response.status_code == 200

response = attacker.get("/attacker")
assert b"captured-login-form" in response.data
assert b"password123" in response.data
assert b"captured-signup-form" in response.data
assert b"capture123" in response.data

response = attacker.get("/vulnerable?q=Inception")
assert b"Inception" in response.data
assert b"Dream heist." in response.data

response = attacker.get("/vulnerable?q=" + payload)
assert payload.encode() in response.data

response = student.get("/secure?q=" + payload)
assert b"script" in response.data
assert payload.encode() not in response.data
assert b"Same Payload, Escaped" not in response.data

response = attacker.get("/secure?q=" + payload)
assert b"Same Payload, Escaped" in response.data

response = student.get("/secure")
assert b"Showing random movies from OMDb." in response.data

response = attacker.post("/reset", follow_redirects=True)
assert b"No captured demo data yet." in response.data
assert b"Inactive: credentials are not being captured." in response.data

print("route checks passed")

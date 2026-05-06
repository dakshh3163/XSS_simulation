# MovieScope XSS Training Lab

This is a controlled Flask application that demonstrates Cross-Site Scripting through a movie search and comment platform. It includes a vulnerable version, a secure version, dummy login, OMDb-powered movie search, random default movies, local credential-capture simulation, and an attacker dashboard.

## Run

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

Seeded credentials:

- `student` / `password123`
- `attacker` / `attacker123`

New users can also sign up through `/signup`. Signup-created users always receive the regular `user` role; the attacker account stays fixed for the training lab.

## Demo Flow

1. Log in with either dummy account.
2. Open `/vulnerable`.
3. Search for a real movie title through OMDb, or paste the training payload shown on the page into the vulnerable comment box or search field.
4. The vulnerable page renders the input with `|safe`, so the script executes and activates the local training payload.
5. Log out, then have a regular user log in or sign up.
6. Visit `/attacker` to view data stored locally through the simulated capture flow.
7. Repeat the same payload on `/secure` and observe that it renders as text instead of executing.

## What Is Vulnerable

The vulnerable template intentionally uses Jinja's `|safe` filter on user-controlled input:

- Search query output
- Stored comment content

That disables autoescaping and allows injected HTML or JavaScript to run.

## Movie Search

Searches use the OMDb API:

```python
API_KEY = "9aa60688"
BASE_URL = "http://www.omdbapi.com/"
```

When no query is provided, the app samples random titles and fetches their details from OMDb. If OMDb is unavailable or returns no results, the app falls back to a small local movie list so the XSS lesson still works offline.

## Payload Reset

The attacker dashboard includes controls to activate, deactivate, and reset the training payload. Reset clears captured data and disables future credential capture.

## What Is Secure

The secure template relies on Jinja's default escaping by rendering values normally:

```jinja2
{{ query }}
{{ comment.content }}
```

This converts characters like `<`, `>`, and quotes into safe HTML entities, preventing the browser from interpreting the payload as executable code.

## Ethics

This project is for local education and defensive training only. The simulated capture endpoint stores data locally in `xss_demo.db` so the attack impact can be observed without sending anything to external systems.

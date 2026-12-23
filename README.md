# SafetyMonitor

Upload a photo of a construction site. Two YOLO11 models look for people, helmets, vests and scaffolding, and the app gives the scene a risk score from 0 to 100.

![SafetyMonitor running in a browser: landing page, then the analysis page](docs/demo.gif)

It is a Flask web app that runs on your own computer, so your photos are not sent to an online service. It started as a student project at Mohammed V University, Rabat (2025-2026). The interface is mostly in French.

## What it detects

| Model file | Classes used by the app |
|---|---|
| `scafandri.pt` | person, helmet, vest |
| `vew.pt` | low-risk scaffolding, high-risk scaffolding, high-risk suspended scaffolding, barrier, cone, danger zone |

For each photo you get:

- the picture with boxes drawn on it
- a risk score, a level, and the points behind them
- one card per person: helmet seen or not, vest seen or not, on a scaffold or not
- a history of your past analyses

![The analysis page before a photo is loaded](docs/monitor.png)

## Quick start

You need Git and Python. These steps were tested on Windows 11 with Python 3.12. The install includes PyTorch and takes about 1 GB of disk space.

**Windows**

```
git clone https://github.com/Marouane-elfadli/security-construction.git
cd security-construction
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
copy .env.example .env
```

Open `.env` in a text editor and write your own password after `ADMIN_PASSWORD=`. Then start the app:

```
.venv\Scripts\python app.py
```

**macOS and Linux** (same steps, not tested yet)

```bash
git clone https://github.com/Marouane-elfadli/security-construction.git
cd security-construction
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
# write your password after ADMIN_PASSWORD= in .env, then:
.venv/bin/python app.py
```

Open http://127.0.0.1:5000/login and sign in as `admin` with the password you chose. Click **Launch Monitor**, drop a photo and click **Analyser l'image**. The first analysis is slower because the models have to load.

The app creates its database (`safetymonitor.db`) and its log (`audit.log`) on the first start. Both stay on your computer and Git ignores them. `ADMIN_PASSWORD` is read only when the database is created, so set it before the first start.

You can also create a normal account on the `/register` page. If you have not set up an email server, the 6-digit code appears in the terminal where the app is running.

## How the score works

A higher score means more risk.

```
score = PPE points (max 50) + scaffold points (max 35) + crowd points (max 15)
```

**PPE points.** Each person starts at 0. The app adds points for what it cannot see, takes the average over all the people, and scales it to 50.

| For each person | On the ground | On a high-risk scaffold |
|---|---|---|
| Helmet not seen | +7 | +12 |
| Vest not seen | +5 | +10 |
| Helmet and vest both seen | 0 | +10 |

**Scaffold points.** Low risk adds 5, high risk adds 20, high-risk suspended adds 35. A worker on a high-risk or suspended scaffold adds 10 more. The total stops at 35.

**Violations and crowd points.** A person confirmed without a helmet or a vest is a violation and gets more points: +15 for the helmet and +10 for the vest on the ground, +25 and +20 on a high-risk scaffold. Each violation after the first adds 5 crowd points. The current models do not trigger this part yet (see [Limits](#limits)).

| Score | Level |
|---|---|
| 0 | SAFE |
| 1-20 | LOW |
| 21-50 | MEDIUM |
| 51-80 | HIGH |
| 81-100 | CRITICAL |

Barriers, cones and danger zones are drawn on the picture but do not change the score. The code is in `compute_global_risk()` in `app.py`.

## Use it from Python

The web page uses a small JSON API, and you can call it too. `requests` is already installed with the app.

```python
import requests

URL = "http://127.0.0.1:5000"
s = requests.Session()  # keeps the login cookie

r = s.post(f"{URL}/api/login", json={"username": "admin", "password": "the password you chose"})
r.raise_for_status()

with open("photo.jpg", "rb") as f:
    r = s.post(f"{URL}/api/analyze", files={"image": f}, data={"conf_vew": 0.25, "conf_scaf": 0.25})
r.raise_for_status()

result = r.json()
print(result["score"], result["level"])
for p in result["persons"]:
    print(p["index"], p["status"], p["helmet_status"], p["vest_status"])
```

| Method | Route | What it does |
|---|---|---|
| POST | `/api/login` | Sign in with JSON `username` and `password` |
| POST | `/api/analyze` | Analyse one image (JPG, PNG, WEBP or BMP, 10 MB max). Limit: 20 per minute, 100 per hour |
| GET | `/api/history` | Your last 50 analyses |
| GET | `/api/status` | Check that the server is up and the model files are there. No login needed |
| GET | `/api/admin/users`, `/api/admin/logs`, `/api/admin/analyses` | Admin only |

The annotated picture comes back in `annotated_b64` as a base64 JPEG.

## Accuracy

These are the validation results that Ultralytics saved inside the two model files at the end of training:

| Model file | Precision | Recall | mAP@50 | mAP@50-95 |
|---|---|---|---|---|
| `vew.pt` (scaffolding and site objects) | 90.6% | 86.3% | 90.1% | 71.9% |
| `scafandri.pt` (people and PPE) | 76.9% | 65.0% | 68.0% | 35.0% |

Both are YOLO11s models trained at 640 px. The datasets are not in this repository, so you cannot reproduce these numbers from here. The landing page inside the app shows other figures (86.9% mAP@50 overall) and a different score formula. They do not match these two files, so rely on this page instead.

## Limits

- This is a student project. It is **not a certified safety tool**, and a score of 0 does not prove that a site is safe. Do not use it to replace a safety inspection.
- It does not flag missing helmets as violations yet. `scafandri.pt` can detect a bare head (`head_nohelmet`), but `app.py` does not use that class, so the person only counts as "helmet not seen". With the current models there are never crowd points, and the highest possible score is 59.
- It has no class for "no vest". A missing vest is only guessed from the fact that no vest was seen.
- It analyses one photo at a time. There is no video or camera input.
- Every annotated picture is saved in the local database, and admins can read all of them. Tell people before you photograph them.
- Keep it on your own machine for now. Passwords are stored with a simple SHA-256 hash, which is too weak for a public website, and the default code to register as an admin is public in `app.py`. Set `ADMIN_REG_CODE` in `.env` if other people can reach the app.

## Project structure

```
app.py                     Flask server, detection, score, accounts and API
vew.pt                     Model for scaffolding and site objects
scafandri.pt               Model for people and PPE
static/                    Web pages: index, login, register, monitor
.env.example               Settings to copy to .env
requirements.txt           Python packages
run.sh                     Installs the packages and starts the app (Linux, macOS)
nginx_safetymonitor.conf   Example nginx configuration for a server
setup_ssl.sh               Example HTTPS setup for a Linux server
README_SECURITY.md         Security notes (in French)
docs/                      Pictures for this page
```

The nginx and HTTPS files are examples and are not part of the tested quick start. Read them before you use them.

## Next steps

- Use `head_nohelmet` in the score, so a bare head becomes a violation
- Add sample photos that are free to share, with their expected results
- Translate the interface into English
- Store passwords with bcrypt or Argon2
- Add automatic tests for the score

## Contributing

Issues and pull requests are welcome, and the list above is a good place to start. If the detection is wrong on a photo, open an issue and describe what you expected. Please do not post photos of people who have not agreed to it.

If the project is useful to you, a star helps other people find it.

## License

The code is under the [MIT License](LICENSE). It uses [Ultralytics YOLO](https://github.com/ultralytics/ultralytics), which is under AGPL-3.0, and the two model files carry the same AGPL-3.0 mark from Ultralytics. Check those terms before you use the project in a product or an online service.

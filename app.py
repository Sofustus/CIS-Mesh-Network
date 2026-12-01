import json, os, sys, base64
import requests
from flask import Flask, request, redirect, render_template_string
import RSA, messaging

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
KEY_FILE = f"keys_{PORT}.json"   # one per instance, so two on one pc get different keys
KEY_SIZE = 256                   # bits per prime -> 512 bit n

def load_or_create_keys():
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE) as f:
            k = json.load(f)
        return k["e"], k["d"], k["n"]
    e, d, n = RSA.generate_keys(KEY_SIZE)
    with open(KEY_FILE, "w") as f:
        json.dump({"e": e, "d": d, "n": n}, f)
    return e, d, n

E, D, N = load_or_create_keys()

app = Flask(__name__)
PEERS = {"Instance 5000": "http://127.0.0.1:5000", "Instance 5001": "http://127.0.0.1:5001", "Instance 5002": "http://127.0.0.1:5002"}
INBOX = []   # kept in memory, cleared on restart

@app.get("/pubkey")
def pubkey():
    return {"e": E, "n": N}

@app.post("/message")
def receive():
    p = request.get_json()
    packet = {"mode": p["mode"], "ek": p["ek"],
              "iv": base64.b64decode(p["iv"]), "ct": base64.b64decode(p["ct"])}
    INBOX.append({"mode": p["mode"], "ct": p["ct"],
                  "text": messaging.decrypt_message(packet, D, N)})
    return {"ok": True}

@app.post("/send")
def send():
    url = PEERS[request.form["recipient"]]
    key = requests.get(url + "/pubkey").json()
    packet = messaging.encrypt_message(request.form["message"], key["e"], key["n"], request.form["mode"])
    requests.post(url + "/message", json={"mode": packet["mode"], "ek": packet["ek"],
        "iv": base64.b64encode(packet["iv"]).decode(), "ct": base64.b64encode(packet["ct"]).decode()})
    return redirect("/")

PAGE = """
<h2>Instance {{ port }}</h2>
<form method="post" action="/send">
  To: <select name="recipient">{% for name in peers %}<option>{{ name }}</option>{% endfor %}</select>
  Mode: <select name="mode"><option>OFB</option><option>CFB</option></select><br>
  <textarea name="message" rows="4" cols="50"></textarea><br>
  <button>Send</button>
</form>
<h3>Inbox</h3>
{% for m in inbox %}<p><b>{{ m.mode }}</b> {{ m.text }}<br><small>ciphertext: {{ m.ct }}</small></p>{% endfor %}
"""

@app.get("/")
def index():
    return render_template_string(PAGE, port=PORT, peers=PEERS, inbox=INBOX)

if __name__ == "__main__":
    app.run(port=PORT)

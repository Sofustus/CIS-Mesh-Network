import sys
from flask import Flask, request, redirect, render_template_string
import RSA, messaging, radio

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
RADIO_PORT = sys.argv[2] if len(sys.argv) > 2 else "COM3"
KEY_SIZE = 256                   # bits per prime -> 512 bit n

E, D, N = RSA.generate_keys(KEY_SIZE)   # new keypair every launch, kept in memory only

app = Flask(__name__)
KEYS = {}      # node number -> their public n, learned from key announcements
INBOX = []     # kept in memory, cleared on restart
MY_NUM = None

def on_packet(sender, data):
    if sender == MY_NUM:
        return
    if data[:1] == b"K":
        n = int.from_bytes(data[1:], "big")
        changed = KEYS.get(sender) != n      # new node, or it restarted with a new key
        KEYS[sender] = n
        if changed and MY_NUM is not None:   # not during startup, the startup announce covers it
            radio.send(radio.pack_key(N))   # reply so they learn our key too
    elif data[:1] == b"M":
        to, packet = radio.unpack_message(data, N)
        if to == MY_NUM:                    # broadcast reaches everyone
            INBOX.append({"from": f"!{sender:08x}", "mode": packet["mode"], "ct": packet["ct"].hex(),
                          "text": messaging.decrypt_message(packet, D, N)})

MY_NUM = radio.start(RADIO_PORT, on_packet)
radio.send(radio.pack_key(N))               # announce the public key at startup

@app.post("/send")
def send():
    to = int(request.form["recipient"])
    text = request.form["message"]
    if len(text.encode("utf-8")) > radio.MAX_TEXT:
        return f"Message too long: max {radio.MAX_TEXT} bytes", 400
    packet = messaging.encrypt_message(text, E, KEYS[to], request.form["mode"])   # e is always 65537
    radio.send(radio.pack_message(to, packet, KEYS[to]))
    return redirect("/")

@app.post("/announce")
def announce():
    radio.send(radio.pack_key(N))   # manual fallback if the startup announce was missed
    return redirect("/")

PAGE = """
<h2>Instance {{ port }} - node !{{ "%08x"|format(me) }}</h2>
<form method="post" action="/announce"><button>Announce my key</button></form>
<form method="post" action="/send">
  To: <select name="recipient">
    {% for num in keys %}<option value="{{ num }}">!{{ "%08x"|format(num) }}</option>
    {% else %}<option disabled>no keys heard yet, refresh in a few seconds</option>{% endfor %}
  </select>
  Mode: <select name="mode"><option>OFB</option><option>CFB</option></select><br>
  <textarea name="message" rows="4" cols="50"></textarea><br>
  <small>max {{ max_text }} bytes</small><br>
  <button>Send</button>
</form>
<h3>Inbox</h3>
{% for m in inbox %}<p><b>{{ m.mode }}</b> from {{ m.from }}: {{ m.text }}<br><small>ciphertext: {{ m.ct }}</small></p>{% endfor %}
"""

@app.get("/")
def index():
    return render_template_string(PAGE, port=PORT, me=MY_NUM, keys=list(KEYS), inbox=INBOX,
                                  max_text=radio.MAX_TEXT)

if __name__ == "__main__":
    app.run(port=PORT)

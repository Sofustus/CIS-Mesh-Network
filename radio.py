import meshtastic.serial_interface
from meshtastic import portnums_pb2
from pubsub import pub

MAX_PAYLOAD = 233                         # meshtastic's limit per packet
MAX_TEXT = MAX_PAYLOAD - (1 + 4 + 1 + 64 + 32)   # = 131 bytes of message with 512 bit keys

_iface = None
_on_packet = None

def _receive(packet, interface): 
    d = packet.get("decoded", {})
    if d.get("portnum") == "PRIVATE_APP": 
        _on_packet(packet["from"], d["payload"])

def start(port, on_packet):
    global _iface, _on_packet
    _on_packet = on_packet
    pub.subscribe(_receive, "meshtastic.receive")
    _iface = meshtastic.serial_interface.SerialInterface(port)
    return _iface.myInfo.my_node_num  

def send(data):
    _iface.sendData(data, portNum=portnums_pb2.PortNum.PRIVATE_APP, wantAck=True)   # broadcast, retried if lost

# packet layout (bytes):
#   key announce: b"K" + n
#   message:      b"M" + to (4 bytes) + mode (b"O"/b"C") + ek + iv (32) + ct
def pack_key(n):
    return b"K" + n.to_bytes((n.bit_length() + 7) // 8, "big")

def pack_message(to, packet, n):
    n_len = (n.bit_length() + 7) // 8
    return (b"M" + to.to_bytes(4, "big") + packet["mode"][0].encode()
            + packet["ek"].to_bytes(n_len, "big") + packet["iv"] + packet["ct"])

def unpack_message(data, n):
    n_len = (n.bit_length() + 7) // 8
    to = int.from_bytes(data[1:5], "big")
    mode = {"O": "OFB", "C": "CFB"}[chr(data[5])]
    ek = int.from_bytes(data[6:6 + n_len], "big")
    iv = data[6 + n_len:6 + n_len + 32]
    ct = data[6 + n_len + 32:]
    return to, {"mode": mode, "ek": ek, "iv": iv, "ct": ct}

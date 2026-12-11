"""The lag from an EndpointSlice change to its answer (D230): `lag.py <port> <namespace> <slice> <name> <first>
<changes>`, run in the loader container, the API server's address and credentials in /w/api/ (bench.py writes them).

Each change replaces the address of the slice's first endpoint, whose hostname makes `<name>`, by a JSON patch;
the name's A is then asked of the server on 127.0.0.1:<port> every POLL_S, from just before the patch is sent, until
an answer holds the new address. The lag is the time from the sending of the patch to that answer, so it holds the
API server's write and watch, the server's update, and up to POLL_S of polling. A change waits SETTLE_S after the
answer to the one before, longer than dedensd's minimum between two updates (D225's throttle: a second). Prints
`{"lags_ms": [...], "timeouts": n}`: a change not answered within TIMEOUT_S is a timeout, and the server's
answers have to catch up before the next one.
"""

import json
import pathlib
import socket
import ssl
import struct
import sys
import time
import urllib.request

POLL_S = 0.010
SETTLE_S = 1.0
TIMEOUT_S = 30.0
API = pathlib.Path("/w/api")
A = 1


def query(qid, name, qtype=A):
    """A DNS query for `name` (no final dot) and `qtype`, class IN, recursion not desired (RFC 1035 section 4.1)."""
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", qtype, 1)


def skip_name(message, i):
    """The offset after the name at `i`: its labels up to the root, or up to a compression pointer (RFC 1035 section
    4.1.4), which ends it."""
    while True:
        length = message[i]
        if length == 0:
            return i + 1
        if length & 0xC0 == 0xC0:
            return i + 2
        i += 1 + length


def addresses(message, qid):
    """The A addresses of the answer section of `message` if it is the response of id `qid`, else None."""
    if len(message) < 12:
        return None
    rid, flags, questions, answers = struct.unpack(">HHHH", message[:8])
    if rid != qid or not flags & 0x8000:
        return None
    i = 12
    for _ in range(questions):
        i = skip_name(message, i) + 4
    out = set()
    for _ in range(answers):
        i = skip_name(message, i)
        rtype, _, _, length = struct.unpack(">HHIH", message[i:i + 10])
        i += 10
        if rtype == A and length == 4:
            out.add(socket.inet_ntoa(message[i:i + 4]))
        i += length
    return out


def percentile(values, p):
    """The nearest-rank `p`th percentile of `values`, which are not empty."""
    ordered = sorted(values)
    return ordered[max(0, -(-len(ordered) * p // 100) - 1)]


def patch(address):
    """The JSON patch (RFC 6902) setting the slice's first endpoint's address."""
    return json.dumps([{"op": "replace", "path": "/endpoints/0/addresses/0", "value": address}]).encode()


def change_address(i):
    """The address of change `i`, in 10.254.0.0/16: no endpoint's of the bench's Services."""
    if not 0 <= i < 1 << 16:
        raise ValueError(f"change {i}: past 10.254.0.0/16")
    return f"10.254.{i >> 8}.{i & 255}"


class Api:
    """The API server of /w/api: its URL in `server`, its CA and the client's certificate and key in PEM files."""

    def __init__(self, directory=API):
        self.server = (directory / "server").read_text().strip()
        self.context = ssl.create_default_context(cafile=str(directory / "ca.pem"))
        self.context.load_cert_chain(str(directory / "cert.pem"), str(directory / "key.pem"))

    def patch_slice(self, namespace, name, address):
        request = urllib.request.Request(
            f"{self.server}/apis/discovery.k8s.io/v1/namespaces/{namespace}/endpointslices/{name}",
            data=patch(address), method="PATCH", headers={"Content-Type": "application/json-patch+json"})
        with urllib.request.urlopen(request, context=self.context, timeout=10) as response:
            response.read()


def lag(api, sock, namespace, slice_name, name, address, qid):
    """The seconds from the patch setting `address` to the first answer holding it, or None past TIMEOUT_S; the next
    query id."""
    t0 = time.monotonic()
    api.patch_slice(namespace, slice_name, address)
    tick = t0
    while tick - t0 < TIMEOUT_S:
        qid = (qid + 1) & 0xFFFF
        sock.send(query(qid, name))
        tick += POLL_S
        while (left := tick - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                got = addresses(sock.recv(4096), qid)
            except TimeoutError:
                break
            if got is not None and address in got:
                return time.monotonic() - t0, qid
    return None, qid


def main(argv):
    port, namespace, slice_name, name, first, changes = argv[1], argv[2], argv[3], argv[4], int(argv[5]), int(argv[6])
    api = Api()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect(("127.0.0.1", int(port)))
    lags, timeouts, qid = [], 0, 0
    for i in range(first, first + changes):
        time.sleep(SETTLE_S)
        seconds, qid = lag(api, sock, namespace, slice_name, name, change_address(i), qid)
        if seconds is None:
            timeouts += 1
        else:
            lags.append(seconds * 1000)
    print(json.dumps({"lags_ms": lags, "timeouts": timeouts}))


if __name__ == "__main__":
    main(sys.argv)

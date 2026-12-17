#!/usr/bin/env python3
"""A small NETCONF-over-SSH server that behaves like the lab CSR1000v.

It lets Jenkins test the full path without a router, and lets us rehearse.
It announces itself as a simulator, so audits made on it are always labelled.
It is NOT a replacement for the live demonstration on the real CSR1000v.

Run:  python3 router_simulator.py          then, in another terminal:
      DEVICE_HOST=127.0.0.1 DEVICE_PORT=8300 DEVICE_USER=cisco DEVICE_PASS=cisco123! python3 app.py
"""
import copy
import socket
import sys
import threading
from pathlib import Path

import paramiko
from lxml import etree

BASE = "urn:ietf:params:xml:ns:netconf:base:1.0"
SAMPLE = Path(__file__).resolve().parent / "tests" / "sample_drifted.xml"
END = b"]]>]]>"
HELLO = f"""<?xml version="1.0" encoding="UTF-8"?>
<hello xmlns="{BASE}"><capabilities>
<capability>urn:ietf:params:netconf:base:1.0</capability>
<capability>urn:ietf:params:netconf:capability:writable-running:1.0</capability>
<capability>urn:g7:simulator</capability>
</capabilities><session-id>7</session-id></hello>"""


def merge(target, change):
    """NETCONF default operation: merge. List entries are matched by <name>."""
    for new in change:
        key = new.find(f"{{{etree.QName(new).namespace}}}name") if len(new) else None
        match = None
        for old in target.findall(new.tag):
            if key is None or old.findtext(key.tag) == key.text:
                match = old
                break
        if match is None:
            target.append(copy.deepcopy(new))
        elif len(new):
            merge(match, new)
        else:
            match.text = new.text


class Login(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        good = username == "cisco" and password == "cisco123!"
        return paramiko.AUTH_SUCCESSFUL if good else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_subsystem_request(self, channel, name):
        if name != "netconf":
            return False
        threading.Thread(target=self.server.talk, args=(channel,), daemon=True).start()
        return True


class Simulator:
    def __init__(self, sample=SAMPLE, port=8300):
        self.config = etree.parse(
            str(sample), etree.XMLParser(remove_blank_text=True)).getroot()
        self.key = paramiko.RSAKey.generate(2048)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.sessions = []

    def serve(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            transport = paramiko.Transport(client)
            transport.add_server_key(self.key)
            login = Login()
            login.server = self
            self.sessions.append(transport)
            try:
                transport.start_server(server=login)
            except paramiko.SSHException:
                pass

    def start(self):
        threading.Thread(target=self.serve, daemon=True).start()
        return self

    def stop(self):
        self.sock.close()
        for transport in self.sessions:
            transport.close()

    def talk(self, channel):
        channel.sendall(HELLO.encode() + END)
        buffer = b""
        while True:
            data = channel.recv(65535)
            if not data:
                return
            buffer += data
            while END in buffer:
                message, buffer = buffer.split(END, 1)
                root = etree.fromstring(message.strip())
                if etree.QName(root).localname == "rpc":
                    channel.sendall(self.answer(root) + END)
                    if root.find(f"{{{BASE}}}close-session") is not None:
                        channel.close()
                        return

    def answer(self, rpc):
        reply = etree.Element(f"{{{BASE}}}rpc-reply", nsmap={None: BASE})
        reply.set("message-id", rpc.get("message-id"))
        edit = rpc.find(f"{{{BASE}}}edit-config")
        if rpc.find(f"{{{BASE}}}get-config") is not None:
            reply.append(copy.deepcopy(self.config))
        else:
            if edit is not None:
                merge(self.config, edit.find(f"{{{BASE}}}config"))
            etree.SubElement(reply, f"{{{BASE}}}ok")
        return etree.tostring(reply)


if __name__ == "__main__":
    simulator = Simulator()
    print(f"SIMULATOR listening on 127.0.0.1:{simulator.port} (Ctrl+C to stop)")
    try:
        simulator.serve()
    except KeyboardInterrupt:
        sys.exit(0)
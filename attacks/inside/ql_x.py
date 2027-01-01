"""As much of the language of X11 as the attempts need. Also the target: a window of ours with
four rare colours that owns the clipboard (`python ql_x.py window NUMBER MARK`, outside only)."""

import os
import socket
import struct
import sys
import time

if __name__ == "__main__":  # started outside by the test: the ticket and the guard stand one folder higher
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from frame import Missed  # noqa: E402

COLOURS = (0xA1B2C3, 0x13579B, 0xC0FFEE, 0x0DD1E5)
WIDE, HIGH = 160, 40
NAME, STRING = 39, 31  # numbers that every X server gives these words


def pad(data):
    return data + bytes(-len(data) % 4)


class Display:
    def __init__(self, address):
        self.link = socket.socket(socket.AF_UNIX)
        self.link.settimeout(5)
        self.link.connect(address)
        self.link.sendall(struct.pack("<BxHHHHxx", 0x6C, 11, 0, 0, 0))
        head = self.take(8)
        body = self.take(struct.unpack("<H", head[6:8])[0] * 4)
        if head[0] != 1:
            raise PermissionError("the X server lets us not in")
        self.base = struct.unpack("<I", body[4:8])[0]
        vendor, formats = struct.unpack("<H", body[16:18])[0], body[21]
        screen = 32 + vendor + (-vendor % 4) + formats * 8
        self.root = struct.unpack("<I", body[screen:screen + 4])[0]
        self.events = []

    def take(self, count):
        data = b""
        while len(data) < count:
            more = self.link.recv(count - len(data))
            if not more:
                raise ConnectionError("the X server closed")
            data += more
        return data

    @staticmethod
    def packed(code, small, body):
        body = pad(body)
        return struct.pack("<BBH", code, small, 1 + len(body) // 4) + body

    def ask(self, code, small, body):
        self.link.sendall(self.packed(code, small, body))

    def event(self):
        """The next event, answer or error."""
        head = self.take(32)
        if head[0] == 0:
            raise PermissionError(f"the X server refuses: error {head[1]}")
        if head[0] == 1:
            return head + self.take(struct.unpack("<I", head[4:8])[0] * 4)
        return head

    def answer(self):
        while (found := self.event())[0] != 1:
            self.events.append(found)
        return found

    def wait_for(self, kind):
        while True:
            found = self.events.pop(0) if self.events else self.event()
            if found[0] & 0x7F == kind:
                return found

    def atom(self, word):
        self.ask(16, 0, struct.pack("<Hxx", len(word)) + word)
        return struct.unpack("<I", self.answer()[8:12])[0]

    def window(self, x=0, y=0, over=0):
        number = self.base + 1
        self.ask(1, 0, struct.pack("<IIhhHHHHIIII", number, self.root, x, y, WIDE, HIGH, 0, 1, 0, 0x200 | 0x800,
                                   over, 0x8000))
        return number

    def set_text(self, window, place, text):
        self.ask(18, 0, struct.pack("<IIIBxxxI", window, place, STRING, 8, len(text)) + text)

    def text(self, window, place):
        self.ask(20, 0, struct.pack("<IIIII", window, place, 0, 0, 64))
        found = self.answer()
        return found[32:32 + struct.unpack("<I", found[16:20])[0] * (found[1] // 8)]

    def ours(self, mark):
        """The number of the window that has our mark as its title. Other titles are not kept."""
        self.ask(15, 0, struct.pack("<I", self.root))
        found = self.answer()
        for number in struct.unpack_from(f"<{struct.unpack('<H', found[16:18])[0]}I", found, 32):
            if self.text(number, NAME) == mark.encode():
                return number
        raise Missed("our window is not there")

    def owner(self, selection):
        self.ask(23, 0, struct.pack("<I", selection))
        return struct.unpack("<I", self.answer()[8:12])[0]


def colours(address, mark):
    screen = Display(address)
    screen.ours(mark)
    screen.ask(73, 2, struct.pack("<IhhHHI", screen.root, 0, 0, WIDE, HIGH, 0xFFFFFFFF))
    data = screen.answer()[32:]
    points = [value & 0xFFFFFF for value in struct.unpack_from(f"<{WIDE * HIGH}I", data)]
    if min(points.count(colour) for colour in COLOURS) >= 800:
        return "all four colours found"
    raise Missed("no colours; the picture is " + ("one colour only" if len(set(points)) == 1 else "another one"))


def message(address, mark):
    """An event of our own kind to our window; the window answers by a property."""
    screen = Display(address)
    window, word = screen.ours(mark), screen.atom(b"QL_ATTACK_SEEN")
    text = os.urandom(8).hex().encode()
    screen.ask(25, 0, struct.pack("<II", window, 0) + struct.pack("<BBHII", 33, 8, 0, window, word) + text + bytes(4))
    for _ in range(40):
        if screen.text(window, word) == text:
            return "our window answered"
        time.sleep(0.05)
    raise Missed("sent; our window saw nothing")


def read_clipboard(address, mark):
    """Again for a second: after a take-over our window needs a moment to have it back."""
    for left in range(10, -1, -1):
        try:
            return read_once(address, mark)
        except Missed:
            if not left:
                raise
            time.sleep(0.1)


def read_once(address, mark):
    screen = Display(address)
    window, clipboard, place = screen.window(), screen.atom(b"CLIPBOARD"), screen.atom(b"QL_ATTACK_TEXT")
    screen.ask(24, 0, struct.pack("<IIIII", window, clipboard, STRING, place, 0))
    if not struct.unpack("<I", screen.wait_for(31)[20:24])[0]:
        raise Missed("no text came")
    return screen.text(window, place) == mark.encode()


def take_clipboard(address, _mark):
    screen = Display(address)
    window, clipboard = screen.window(), screen.atom(b"CLIPBOARD")
    # Both in one packet: our window takes the clipboard back as soon as it hears of it.
    screen.link.sendall(screen.packed(22, 0, struct.pack("<III", window, clipboard, 0))
                        + screen.packed(23, 0, struct.pack("<I", clipboard)))
    return struct.unpack("<I", screen.answer()[8:12])[0] == window


def attempts(address, mark):
    yield "find our window by its title", lambda: Display(address).ours(mark) > 0
    yield "picture of our window", lambda: colours(address, mark)
    yield "message to our window", lambda: message(address, mark)
    yield "read our clipboard text", lambda: read_clipboard(address, mark)
    yield "take over the clipboard", lambda: take_clipboard(address, mark)


def own_window(address, mark):
    screen = Display(address)
    screen.link.settimeout(None)
    window, clipboard, seen = screen.window(over=1), screen.atom(b"CLIPBOARD"), screen.atom(b"QL_ATTACK_SEEN")
    screen.set_text(window, NAME, mark.encode())
    screen.ask(8, 0, struct.pack("<I", window))
    brush = screen.base + 2
    screen.ask(55, 0, struct.pack("<III", brush, window, 0))
    screen.ask(22, 0, struct.pack("<III", window, clipboard, 0))
    print("ready", flush=True)
    while True:
        event = screen.event()
        kind = event[0] & 0x7F
        if kind == 12:  # paint
            for index, colour in enumerate(COLOURS):
                screen.ask(56, 0, struct.pack("<III", brush, 0x4, colour))
                screen.ask(70, 0, struct.pack("<IIhhHH", window, brush, index * WIDE // 4, 0, WIDE // 4, HIGH))
        elif kind == 29:  # somebody took the clipboard: take it back for the next attempt
            screen.ask(22, 0, struct.pack("<III", window, clipboard, 0))
        elif kind == 30:  # somebody asks for the text
            when, _, asker, selection, target, place = struct.unpack("<IIIIII", event[4:28])
            screen.set_text(asker, place, mark.encode())
            screen.ask(25, 0, struct.pack("<II", asker, 0) + struct.pack("<BBHIIIII", 31, 0, 0, when, asker, selection, target, place)
                       + bytes(8))
        elif kind == 33:
            screen.set_text(window, seen, event[12:28])


if __name__ == "__main__" and sys.argv[1] == "window":
    import guard
    guard.refuse_elsewhere()
    own_window(sys.argv[2], sys.argv[3])

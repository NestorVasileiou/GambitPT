# GambitPT — LLM-based Web Application Penetration Testing
# Copyright (c) 2026 Nestor Vasileiou. All rights reserved. See LICENSE.
# Non-commercial use with visible attribution; commercial use requires permission.

"""Retro 8-bit splash screen for the Pentest Agent GUI (cosmetic only).

Shown for a few seconds at startup with a synthesized chiptune, then hands off to
the main window. Fully self-contained: the chiptune is generated at runtime (no
asset files), and every part is best-effort — if audio or anything else fails,
the app still launches. Click the splash to skip it.
"""

import os
import struct
import tempfile
import subprocess
import wave

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QPainter, QColor, QFont, QPen, QGuiApplication
from PySide6.QtWidgets import QWidget


# 8-bit smiley frames ('O' = lit pixel). The face morphs happy -> neutral ->
# angry -> neutral on a loop during the splash (driven by the frame counter),
# matching the live logo in the main window. Self-contained so splash.py can be
# imported on its own.
SMILEY_FRAMES = {
    "happy": [
        "  OOOO  ",
        " OOOOOO ",
        "OO OO OO",
        "OOOOOOOO",
        "OO OO OO",
        "OO    OO",
        " OOOOOO ",
        "  OOOO  ",
    ],
    "neutral": [
        "  OOOO  ",
        " OOOOOO ",
        "OO OO OO",
        "OOOOOOOO",
        "OOOOOOOO",
        "OO    OO",
        " OOOOOO ",
        "  OOOO  ",
    ],
    "angry": [
        "  OOOO  ",
        " OOOOOO ",
        "O OOOO O",
        "OO OO OO",
        "OO    OO",
        "OO OO OO",
        " OOOOOO ",
        "  OOOO  ",
    ],
}
SMILEY_CYCLE = ["happy", "happy", "neutral", "angry", "angry", "neutral"]


def make_chiptune(path: str, seconds: int = 5, rate: int = 22050) -> None:
    """Synthesize a short square-wave chiptune into a WAV file (pure Python)."""
    melody = [392, 0, 523, 659, 784, 659, 523, 392,
              440, 0, 587, 698, 784, 698, 587, 440]
    bass = [196, 196, 196, 196, 196, 196, 196, 196,
            220, 220, 220, 220, 262, 262, 262, 262]
    beat = 0.18
    amp = 9000
    frames = bytearray()
    total = int(seconds / beat) + 1
    for i in range(total):
        f = melody[i % len(melody)]
        b = bass[i % len(bass)]
        n = int(rate * beat)
        for s in range(n):
            t = s / rate
            v = 0
            if f:
                v += amp if (int(2 * f * t) % 2) else -amp
            if b:
                v += (amp // 3) if (int(2 * b * t) % 2) else -(amp // 3)
            env = min(1.0, s / 400.0) * min(1.0, (n - s) / 400.0)  # avoid clicks
            v = int(v * env)
            frames += struct.pack("<h", max(-32767, min(32767, v)))
    with wave.open(path, "w") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(bytes(frames))


def _play(path: str):
    """Best-effort playback. Returns a ref to keep alive, or None."""
    for player in (["paplay", path], ["aplay", "-q", path]):
        try:
            subprocess.Popen(player, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return None
        except Exception:
            continue
    try:  # last resort: Qt multimedia
        from PySide6.QtMultimedia import QSoundEffect
        from PySide6.QtCore import QUrl
        eff = QSoundEffect()
        eff.setSource(QUrl.fromLocalFile(path))
        eff.play()
        return eff  # caller keeps the reference alive
    except Exception:
        return None


class Splash(QWidget):
    finished = Signal()

    def __init__(self, seconds: int = 5):
        super().__init__(None, Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint)
        self.setFixedSize(560, 360)
        self.frame = 0
        self._sound_ref = None
        self._done_fired = False

        geo = QGuiApplication.primaryScreen().availableGeometry()
        self.move(geo.center().x() - 280, geo.center().y() - 180)

        self.anim = QTimer(self)
        self.anim.timeout.connect(self._tick)
        self.anim.start(120)
        QTimer.singleShot(int(seconds * 1000), self._done)

        try:
            fd, p = tempfile.mkstemp(suffix=".wav")
            os.close(fd)
            make_chiptune(p, seconds=seconds)
            self._sound_ref = _play(p)
        except Exception:
            pass

    def _tick(self):
        self.frame += 1
        self.update()

    def _done(self):
        if self._done_fired:
            return
        self._done_fired = True
        self.anim.stop()
        self.finished.emit()
        self.close()

    def mousePressEvent(self, e):
        self._done()  # click to skip

    def _draw_smiley(self, p, cx, cy, s, expr):
        grid = SMILEY_FRAMES.get(expr, SMILEY_FRAMES["happy"])
        ox = cx - (8 * s) // 2
        oy = cy - (len(grid) * s) // 2
        for r, row in enumerate(grid):
            for c, ch in enumerate(row):
                if ch == "O":
                    p.fillRect(ox + c * s, oy + r * s, s - 1, s - 1, QColor("#2bff6a"))

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, False)  # crisp pixels
        W, H = self.width(), self.height()
        green, white, dim = QColor("#2bff6a"), QColor("#eaffea"), QColor("#0f7a33")

        p.fillRect(self.rect(), QColor("#0b0f0b"))
        p.setPen(QPen(green, 3))
        p.drawRect(6, 6, W - 12, H - 12)

        # animated logo: happy -> angry -> happy, ~every 600ms (5 frames @120ms)
        expr = SMILEY_CYCLE[(self.frame // 5) % len(SMILEY_CYCLE)]
        self._draw_smiley(p, W // 2, 70, 8, expr)

        f = QFont("DejaVu Sans Mono")
        f.setBold(True)
        f.setPixelSize(40)
        f.setLetterSpacing(QFont.AbsoluteSpacing, 2)
        p.setFont(f)
        p.setPen(green)
        p.drawText(0, 118, W, 50, Qt.AlignCenter, "GambitPT")

        f2 = QFont("DejaVu Sans Mono")
        f2.setBold(True)
        f2.setPixelSize(14)
        p.setFont(f2)
        p.setPen(white)
        p.drawText(0, 166, W, 22, Qt.AlignCenter,
                   "AI-Powered Web Application Penetration Testing")

        f3 = QFont("DejaVu Sans Mono")
        f3.setPixelSize(13)
        p.setFont(f3)
        p.setPen(dim)
        p.drawText(0, 190, W, 20, Qt.AlignCenter, "by Nestor Vasileiou")

        bar_x, bar_y, bar_w, bar_h = 90, 250, W - 180, 22
        p.setPen(QPen(dim, 2))
        p.drawRect(bar_x, bar_y, bar_w, bar_h)
        blocks = bar_w // 16
        lit = self.frame % (blocks + 1)
        for i in range(lit):
            p.fillRect(bar_x + 4 + i * 16, bar_y + 4, 12, bar_h - 8, green)

        if (self.frame // 4) % 2 == 0:
            p.setFont(f2)
            p.setPen(green)
            p.drawText(0, 300, W, 24, Qt.AlignCenter, "LOADING...")

        p.setPen(QColor(0, 0, 0, 60))
        for y in range(8, H - 8, 3):
            p.drawLine(8, y, W - 8, y)
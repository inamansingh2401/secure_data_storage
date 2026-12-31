"""Safe Vault desktop dashboard presentation widgets."""

from __future__ import annotations

import shutil
from pathlib import Path

from PySide6.QtCore import QRect, Qt, QSize, QTimer
from PySide6.QtGui import QColor, QFont, QIcon, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (QComboBox, QDialog, QFrame, QHBoxLayout, QLabel, QListWidget, QMessageBox,
                               QProgressBar, QPushButton, QScrollArea, QSizePolicy,
                               QStackedWidget, QStyle, QStyledItemDelegate,
                               QStyleOptionButton, QVBoxLayout, QWidget)


BLUE = "#2c9dff"
MUTED = "#a9b8d4"
GREEN = "#3ddc97"
AMBER = "#ffc163"
RED = "#ff7a80"

# QListWidgetItem role holding a pre-formatted right-hand caption (for example a size).
DETAIL_ROLE = int(Qt.ItemDataRole.UserRole) + 1

STYLE = """
QWidget { color: #f5f7ff; font-family: 'Segoe UI'; }
QWidget#appRoot { background: #0b111c; }
QWidget#plainRow { background: transparent; }
QWidget#pageContent { background: #0b111c; }
QWidget#qt_scrollarea_viewport { background: #0b111c; }
QFrame#topBar { background: #0d141f; border-bottom: 1px solid #273246; }
QPushButton { border: 0; background: transparent; color: #f5f7ff; text-align: left; font-size: 16px; }
QPushButton:hover { color: #45aaff; }
QPushButton#windowControl { text-align: center; font-size: 20px; }
QPushButton#windowControl:hover { background: #1d2c40; color: white; }
QPushButton#closeControl { text-align: center; font-size: 21px; }
QPushButton#closeControl:hover { background: #b6424b; color: white; }
QPushButton#navButton { border-radius: 13px; color: #f1f4ff; padding: 10px 19px; text-align: left; font-size: 15px; }
QPushButton#navButton:hover { background: #1c2d45; color: white; }
QPushButton#navButton[active="true"] { background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #102d5c,stop:1 #1b65cf); border-left: 4px solid #35a8ff; }
QFrame#card { border: 1px solid #34435d; border-radius: 18px; background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #1a2536,stop:1 #111b2a); }
QFrame#authCard { border: 1px solid #26364c; border-radius: 14px; background: #0d1622; }
QRadioButton#authChoice { border: 1px solid #26364c; border-radius: 12px; background: #101a29; padding: 12px; font-size: 14px; spacing: 10px; }
QRadioButton#authChoice:hover, QRadioButton#authChoice:focus { border-color: #328efa; }
QCheckBox { font-size: 14px; spacing: 9px; }
QRadioButton::indicator, QCheckBox::indicator { width: 14px; height: 14px; border: 2px solid #5b6d8d; background: #0d1622; }
QRadioButton::indicator { border-radius: 9px; }
QCheckBox::indicator { border-radius: 4px; }
QRadioButton::indicator:checked, QCheckBox::indicator:checked { border-color: #7cc4ff; background: #2c9dff; }
QRadioButton#authChoice:checked { border-color: #328efa; background: #14233a; }
QPushButton#authDevice { border: 1px solid #26364c; border-radius: 12px; background: #101a29; padding: 12px; text-align: left; font-size: 14px; }
QPushButton#authDevice:hover { border-color: #328efa; }
QFrame#statusCard { border: 1px solid #34435d; border-radius: 16px; background: rgba(14,22,35,175); }
QPushButton#primary { background: #1768ce; border-radius: 10px; padding: 10px 16px; font-weight: 600; text-align: center; }
QPushButton#primary:hover { background: #2586ed; color: white; }
QPushButton#primary:pressed { background: #1256ab; }
QPushButton#danger { border: 1px solid #7a3a44; border-radius: 10px; padding: 9px 16px; text-align: center; color: #ff9a9f; }
QPushButton#danger:hover { background: #3a1d25; border-color: #ff7a80; color: #ffc2c5; }
QPushButton#outline { border: 1px solid #34435d; border-radius: 10px; padding: 10px 16px; text-align: center; }
QPushButton#outline:hover { border-color: #2c9dff; }
QPushButton#outline:pressed { background: #14233a; }
QPushButton#primary, QPushButton#outline, QPushButton#danger { font-size: 14px; min-height: 20px; }
QPushButton#primary:disabled { background: #1a2a42; color: #6f7f9b; }
QPushButton#outline:disabled, QPushButton#danger:disabled { color: #5d6b85; border-color: #222e42; }
QPushButton#primary:focus, QPushButton#outline:focus, QPushButton#danger:focus, QPushButton#authDevice:focus { border: 1px solid #7cc4ff; }
QPushButton#navButton:focus { background: #1c2d45; }
QProgressBar { border: 0; border-radius: 7px; background: #394862; height: 14px; }
QProgressBar::chunk { background: #2c9dff; border-radius: 7px; }
QLineEdit, QComboBox { border: 1px solid #34435d; border-radius: 10px; background: #101a29; color: #f5f7ff; padding: 9px 12px; font-size: 14px; selection-background-color: #1b65cf; }
QLineEdit:focus, QComboBox:focus { border-color: #2c9dff; }
QComboBox QAbstractItemView { background: #172131; color: #f5f7ff; selection-background-color: #1b65cf; }
QScrollArea { border: 0; background: transparent; }
QScrollArea > QWidget > QWidget { background: transparent; }
QComboBox::drop-down { border: 0; width: 30px; }
QComboBox::down-arrow { image: none; }
QListWidget { border: 1px solid #34435d; border-radius: 12px; background: #101a29; padding: 6px; outline: 0; font-size: 14px; }
QListWidget:focus { border-color: #2c9dff; }
QScrollBar:vertical { background: #0b111c; width: 10px; margin: 0; }
QScrollBar::handle:vertical { background: #34435d; border-radius: 4px; min-height: 36px; }
QScrollBar::handle:vertical:hover { background: #4a5f84; }
QScrollBar:horizontal { background: #0b111c; height: 10px; margin: 0; }
QScrollBar::handle:horizontal { background: #34435d; border-radius: 4px; min-width: 36px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QToolTip { background: #172131; color: #f5f7ff; border: 1px solid #34435d; padding: 5px; }
QDialog { background: #111b2a; }
QDialog QLabel { font-size: 14px; background: transparent; }
QDialog QLineEdit { min-width: 320px; }
QDialog QCheckBox { font-size: 14px; spacing: 9px; }
QDialog QPushButton { border: 1px solid #34435d; border-radius: 9px; padding: 8px 18px; min-width: 62px; text-align: center; font-size: 14px; }
QDialog QPushButton:hover { border-color: #2c9dff; }
QDialog QPushButton:default { background: #1768ce; border-color: #1768ce; font-weight: 600; }
QDialog QPushButton:default:hover { background: #2586ed; color: white; }
QDialog QPushButton:disabled { background: #1a2a42; border-color: #1a2a42; color: #6f7f9b; }
"""


def label(text: str, size: int = 16, color: str = "#f5f7ff", bold: bool = False) -> QLabel:
    item = QLabel(text)
    # Pixels, like the stylesheet: point sizes rendered a third larger than intended.
    font = QFont("Segoe UI")
    font.setPixelSize(size)
    font.setBold(bold)
    item.setFont(font)
    # The size is repeated here because the window stylesheet outranks setFont().
    item.setStyleSheet(f"color: {color}; background: transparent; font-size: {size}px;")
    return item


def format_size(size: int) -> str:
    value = float(max(0, size))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return "0 B"


def stored_size(manifest: dict) -> int:
    """Plaintext size of everything the vault keeps: current files, versions, and bin."""
    records = list(manifest.get("files", {}).values())
    records.extend(item.get("file", {}) for item in manifest.get("trash", {}).values())
    return sum(max(0, version.get("size", 0)) for record in records
               for version in (record.get("current", {}), *record.get("history", [])))


def file_kind(name: str) -> tuple[str, str]:
    """Short badge text and colour for a vault path."""
    if name.endswith("/"):
        return "DIR", "#55698c"
    extension = Path(name).suffix.lstrip(".").upper()[:3] or "FILE"
    return extension, {"PDF": "#d9444a", "ZIP": "#a87400", "DOC": "#1f78d1", "XLS": "#16875a",
                       "MP4": "#8a45cc", "JPG": "#b0508f", "PNG": "#b0508f"}.get(extension, "#3f6fae")


def make_icon(kind: str, size: int = 32, color: str = MUTED) -> QIcon:
    canvas = QPixmap(size, size)
    canvas.fill(Qt.GlobalColor.transparent)
    painter = QPainter(canvas)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.scale(size / 48, size / 48)
    painter.setPen(QPen(QColor(color), 3, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    if kind == "home":
        painter.drawLine(7, 24, 24, 9); painter.drawLine(24, 9, 41, 24)
        painter.drawLine(11, 22, 11, 40); painter.drawLine(11, 40, 37, 40)
        painter.drawLine(37, 40, 37, 22); painter.drawRect(21, 28, 7, 12)
    elif kind == "files":
        painter.drawRoundedRect(7, 16, 34, 26, 3, 3)
        painter.drawLine(7, 16, 7, 11); painter.drawLine(7, 11, 21, 11)
        painter.drawLine(21, 11, 26, 16)
    elif kind in ("versions", "storage"):
        for dy in (0, 9, 18):
            path = QPainterPath()
            path.moveTo(24, 7 + dy); path.lineTo(42, 15 + dy)
            path.lineTo(24, 23 + dy); path.lineTo(6, 15 + dy)
            path.closeSubpath(); painter.drawPath(path)
    elif kind == "backup":
        path = QPainterPath(); path.moveTo(14, 35)
        path.cubicTo(4, 35, 4, 22, 15, 21)
        path.cubicTo(16, 6, 36, 6, 38, 22)
        path.cubicTo(48, 25, 43, 36, 35, 36)
        painter.drawPath(path)
        painter.drawLine(25, 40, 25, 25); painter.drawLine(19, 31, 25, 25)
        painter.drawLine(31, 31, 25, 25)
    elif kind == "activity":
        path = QPainterPath(); path.moveTo(4, 25); path.lineTo(13, 25)
        path.lineTo(18, 15); path.lineTo(25, 36); path.lineTo(31, 20)
        path.lineTo(35, 25); path.lineTo(44, 25); painter.drawPath(path)
    elif kind == "settings":
        painter.drawEllipse(14, 14, 20, 20)
        painter.drawEllipse(21, 21, 6, 6)
        for a, b, c, d in ((24,4,24,13),(24,35,24,44),(4,24,13,24),(35,24,44,24),
                           (9,9,15,15),(33,33,39,39),(9,39,15,33),(33,15,39,9)):
            painter.drawLine(a, b, c, d)
    elif kind == "bell":
        painter.drawArc(12, 12, 24, 27, 0, 180 * 16)
        painter.drawLine(12, 26, 8, 37); painter.drawLine(8, 37, 40, 37)
        painter.drawLine(40, 37, 36, 26); painter.drawEllipse(22, 40, 4, 4)
    elif kind == "usb":
        painter.drawRoundedRect(13, 17, 22, 26, 3, 3)
        painter.drawRect(18, 7, 12, 10)
        painter.drawEllipse(22, 27, 4, 4)
    elif kind == "laptop":
        painter.drawRoundedRect(10, 10, 28, 20, 3, 3)
        painter.drawLine(5, 37, 43, 37)
    elif kind == "document":
        path = QPainterPath(); path.moveTo(10, 5); path.lineTo(30, 5)
        path.lineTo(39, 14); path.lineTo(39, 43); path.lineTo(10, 43)
        path.closeSubpath(); painter.drawPath(path)
        painter.drawLine(30, 5, 30, 14); painter.drawLine(30, 14, 39, 14)
    elif kind == "camera":
        painter.drawRoundedRect(5, 14, 38, 27, 4, 4)
        painter.drawRect(12, 8, 12, 6)
        painter.drawEllipse(18, 20, 13, 13)
    elif kind in ("eye", "eye-off"):
        path = QPainterPath(); path.moveTo(5, 24)
        path.quadTo(24, 4, 43, 24); path.quadTo(24, 44, 5, 24)
        painter.drawPath(path); painter.drawEllipse(18, 18, 12, 12)
        if kind == "eye-off":
            painter.drawLine(9, 41, 39, 7)
    painter.end()
    return QIcon(canvas)


class DriveCombo(QComboBox):
    """Combo box with a painted chevron, since a styled box loses the native arrow."""

    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(MUTED if self.isEnabled() else "#5d6b85"), 2))
        x, y = self.width() - 20, self.height() // 2
        painter.drawLine(x - 4, y - 2, x, y + 2)
        painter.drawLine(x, y + 2, x + 4, y - 2)


class ElidedButton(QPushButton):
    """Text button that shortens a long file name instead of widening the page."""

    def __init__(self, text: str):
        super().__init__(text)
        self.setToolTip(text)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)

    def paintEvent(self, event):
        option = QStyleOptionButton()
        self.initStyleOption(option)
        option.text = option.fontMetrics.elidedText(self.text(), Qt.TextElideMode.ElideMiddle, self.width() - 4)
        self.style().drawControl(QStyle.ControlElement.CE_PushButton, option, QPainter(self), self)


class ProgressBox(QDialog):
    """Modal progress for one background job. Closing it asks the job to stop."""

    def __init__(self, parent, title: str, on_cancel):
        super().__init__(parent)
        self.on_cancel = on_cancel
        self.setWindowTitle("Safe Vault")
        self.setModal(True)
        self.setMinimumWidth(420)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 18)
        layout.setSpacing(12)
        self.title = label(title, 15, bold=True)
        self.title.setWordWrap(True)
        layout.addWidget(self.title)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setRange(0, 100)
        layout.addWidget(self.bar)
        row = QHBoxLayout()
        self.detail = label("Starting…", 13, MUTED)
        row.addWidget(self.detail, 1)
        self.cancel = QPushButton("Cancel")
        self.cancel.setAutoDefault(False)
        self.cancel.clicked.connect(self.reject)
        row.addWidget(self.cancel)
        layout.addLayout(row)

    def set_percent(self, percent: int):
        self.bar.setValue(percent)
        if self.cancel.isEnabled():
            self.detail.setText("Finishing…" if percent >= 100 else f"{percent}%")

    def reject(self):
        # The window stays until the job has really stopped and cleaned up.
        self.cancel.setEnabled(False)
        self.detail.setText("Cancelling…")
        self.on_cancel()


class RowDelegate(QStyledItemDelegate):
    """Draw a list row as badge, name, and right-aligned caption."""

    def sizeHint(self, option, index):
        return QSize(120, 44)

    def paint(self, painter, option, index):
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        area = option.rect.adjusted(2, 2, -2, -2)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)
        if selected or hovered:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#1b57ad" if selected else "#18263b"))
            painter.drawRoundedRect(area, 8, 8)
        name = index.data(Qt.ItemDataRole.DisplayRole) or ""
        kind, color = file_kind(name.split("  ·  ")[0])
        badge = QRect(area.left() + 10, area.center().y() - 11, 38, 23)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(color))
        painter.drawRoundedRect(badge, 5, 5)
        font = QFont(option.font)
        font.setPixelSize(10)
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(QColor("white"))
        painter.drawText(badge, Qt.AlignmentFlag.AlignCenter, kind)
        font.setPixelSize(13)
        font.setBold(False)
        painter.setFont(font)
        detail = index.data(DETAIL_ROLE) or ""
        width = painter.fontMetrics().horizontalAdvance(detail)
        right = area.adjusted(0, 0, -14, 0)
        painter.setPen(QColor("#dbe6fb" if selected else MUTED))
        painter.drawText(right, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, detail)
        font.setPixelSize(14)
        painter.setFont(font)
        painter.setPen(QColor("#f5f7ff"))
        text = QRect(badge.right() + 14, area.top(), right.right() - width - badge.right() - 34, area.height())
        painter.drawText(text, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                         painter.fontMetrics().elidedText(name, Qt.TextElideMode.ElideMiddle, text.width()))
        painter.restore()


class VaultList(QListWidget):
    """List with file rows and a message in place of a blank box when empty."""

    def __init__(self, empty_text: str):
        super().__init__()
        self.empty_text = empty_text
        self.setMouseTracking(True)
        self.setItemDelegate(RowDelegate(self))
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

    def paintEvent(self, event):
        super().paintEvent(event)
        if not self.count():
            painter = QPainter(self.viewport())
            painter.setPen(QColor(MUTED))
            painter.drawText(self.viewport().rect().adjusted(20, 8, -20, -8),
                             Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap, self.empty_text)


class IconBadge(QWidget):
    def __init__(self, kind: str, color: str = BLUE):
        super().__init__()
        self.kind, self.color = kind, color
        self.setFixedSize(60, 60)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        gradient = QLinearGradient(0, 0, 60, 60)
        gradient.setColorAt(0, QColor("#2d405b"))
        gradient.setColorAt(1, QColor("#1b2b42"))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(gradient)
        painter.drawEllipse(1, 1, 58, 58)
        make_icon(self.kind, 32, self.color).paint(painter, 14, 14, 32, 32)


class Shield(QWidget):
    def __init__(self, size: int = 56):
        super().__init__()
        self.setFixedSize(size, size)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.scale(self.width() / 56, self.height() / 56)
        path = QPainterPath()
        path.moveTo(28, 3)
        path.cubicTo(39, 9, 46, 10, 49, 11)
        path.lineTo(49, 28)
        path.cubicTo(49, 40, 40, 48, 28, 54)
        path.cubicTo(16, 48, 7, 40, 7, 28)
        path.lineTo(7, 11)
        path.cubicTo(13, 10, 20, 7, 28, 3)
        painter.setPen(QPen(QColor("#58a9ff"), 5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.drawPath(path)
        painter.setPen(QPen(QColor("#58a9ff"), 4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.drawLine(20, 27, 26, 33)
        painter.drawLine(26, 33, 37, 21)


class Sidebar(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._wave_phase = 0.0
        self._wave_timer = QTimer(self)
        self._wave_timer.setInterval(36)
        self._wave_timer.timeout.connect(self._advance_wave)
        self._wave_timer.start()

    def _advance_wave(self):
        self._wave_phase = (self._wave_phase + 0.004) % 1.18
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        bg = QLinearGradient(0, 0, self.width(), self.height())
        bg.setColorAt(0, QColor("#172333"))
        bg.setColorAt(0.45, QColor("#101a29"))
        bg.setColorAt(1, QColor("#0e1c32"))
        painter.fillRect(self.rect(), bg)
        h, w = self.height(), self.width()
        wave = QPainterPath()
        wave.moveTo(0, h * .85)
        wave.cubicTo(w * .18, h * .78, w * .38, h * .83, w * .59, h * .72)
        wave.cubicTo(w * .77, h * .63, w * .88, h * .66, w, h * .60)
        below = QPainterPath(wave)
        below.lineTo(w, h)
        below.lineTo(0, h)
        below.closeSubpath()
        wash = QLinearGradient(0, h * .78, w, h * .78)
        wash.setColorAt(0, QColor(22, 93, 194, 76))
        wash.setColorAt(.52, QColor(24, 83, 174, 48))
        wash.setColorAt(1, QColor(14, 38, 76, 12))
        painter.fillPath(below, wash)
        for width, alpha in ((26, 13), (13, 24), (5, 58), (1.5, 98)):
            painter.setPen(QPen(QColor(43, 143, 255, alpha), width,
                                Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            painter.drawPath(wave)
        pulse = QPainterPath()
        for step in range(32):
            position = self._wave_phase + step * .0038
            if position > 1:
                break
            point = wave.pointAtPercent(position)
            if pulse.isEmpty():
                pulse.moveTo(point)
            else:
                pulse.lineTo(point)
        if not pulse.isEmpty():
            for width, color in ((22, QColor(22, 137, 255, 28)),
                                 (10, QColor(34, 157, 255, 63)),
                                 (2.5, QColor(86, 185, 255, 185))):
                painter.setPen(QPen(color, width, Qt.PenStyle.SolidLine,
                                    Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
                painter.drawPath(pulse)


class TitleBar(QFrame):
    def __init__(self, window):
        super().__init__()
        self.window = window
        self.setObjectName("topBar")
        self.setFixedHeight(45)
        row = QHBoxLayout(self)
        row.setContentsMargins(29, 0, 8, 0)
        row.setSpacing(8)
        row.addWidget(Shield(29))
        row.addWidget(label("Safe Vault", 15, bold=True))
        row.addStretch()
        for text, name, action in (("−", "windowControl", window.showMinimized),
                                   ("□", "windowControl", self.toggle_maximize),
                                   ("×", "closeControl", window.close)):
            button = QPushButton(text)
            button.setObjectName(name)
            button.setFixedSize(54, 43)
            button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            button.setAccessibleName({"−": "Minimize", "□": "Maximize or restore", "×": "Close"}[text])
            button.clicked.connect(action)
            row.addWidget(button)

    def toggle_maximize(self):
        self.window.showNormal() if self.window.isMaximized() else self.window.showMaximized()

    def mousePressEvent(self, event):
        handle = self.window.windowHandle()
        if event.button() == Qt.MouseButton.LeftButton and handle is not None:
            # The window manager performs the move, so Windows edge snapping works.
            handle.startSystemMove()

    def mouseDoubleClickEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.toggle_maximize()


class EdgeGrip(QWidget):
    """Thin invisible handle that makes one edge of a frameless window resizable."""

    SIZE = 5

    def __init__(self, window, edges: Qt.Edge, cursor: Qt.CursorShape):
        super().__init__(window)
        self.edges = edges
        self.setCursor(cursor)

    @classmethod
    def install(cls, window) -> list["EdgeGrip"]:
        left, right, top, bottom = (Qt.Edge.LeftEdge, Qt.Edge.RightEdge, Qt.Edge.TopEdge, Qt.Edge.BottomEdge)
        shape = Qt.CursorShape
        return [cls(window, edges, cursor) for edges, cursor in (
            (left, shape.SizeHorCursor), (right, shape.SizeHorCursor),
            (top, shape.SizeVerCursor), (bottom, shape.SizeVerCursor),
            (left | top, shape.SizeFDiagCursor), (right | bottom, shape.SizeFDiagCursor),
            (right | top, shape.SizeBDiagCursor), (left | bottom, shape.SizeBDiagCursor))]

    def place(self):
        window, size = self.parentWidget(), self.SIZE
        width, height = window.width(), window.height()
        has = lambda edge: bool(self.edges & edge)
        across = has(Qt.Edge.LeftEdge) or has(Qt.Edge.RightEdge)
        down = has(Qt.Edge.TopEdge) or has(Qt.Edge.BottomEdge)
        if across and down:
            size *= 2
        x = width - size if has(Qt.Edge.RightEdge) else 0
        y = height - size if has(Qt.Edge.BottomEdge) else 0
        self.setGeometry(x, y, size if across else width, size if down else height)
        self.setVisible(not window.isMaximized())
        self.raise_()

    def mousePressEvent(self, event):
        handle = self.window().windowHandle()
        if event.button() == Qt.MouseButton.LeftButton and handle is not None:
            handle.startSystemResize(self.edges)


class AuthShell(QWidget):
    """Centered, scrollable entry surface shared by login and first setup."""

    def __init__(self, window):
        super().__init__()
        self.setObjectName("appRoot")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(TitleBar(window))
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        host = QWidget()
        host.setObjectName("pageContent")
        row = QHBoxLayout(host)
        row.setContentsMargins(20, 14, 20, 14)
        row.addStretch(1)
        panel = QFrame()
        panel.setObjectName("authCard")
        panel.setMinimumWidth(520)
        panel.setMaximumWidth(600)
        self.content = QVBoxLayout(panel)
        self.content.setContentsMargins(44, 20, 44, 18)
        self.content.setSpacing(12)
        row.addWidget(panel, 4, Qt.AlignmentFlag.AlignVCenter)
        row.addStretch(1)
        scroll.setWidget(host)
        outer.addWidget(scroll)


class Shell(QWidget):
    NAV = (("home", "Dashboard"), ("files", "My Files"), ("versions", "Versions"),
           ("backup", "Backup & Recovery"), ("activity", "Activity Logs"),
           ("settings", "Settings"))

    def __init__(self, window, connected: bool):
        super().__init__()
        self.setObjectName("appRoot")
        self.nav_buttons = {}
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(TitleBar(window))
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        outer.addLayout(body, 1)
        side = Sidebar()
        side.setFixedWidth(264)
        body.addWidget(side)
        side_layout = QVBoxLayout(side)
        side_layout.setContentsMargins(16, 28, 16, 20)
        side_layout.setSpacing(0)
        brand = QHBoxLayout()
        brand.setSpacing(14)
        brand.addWidget(Shield(48))
        words = QVBoxLayout()
        words.setSpacing(0)
        self.brand_label = label("Safe Vault", 19, bold=True)
        words.addWidget(self.brand_label)
        words.addWidget(label("Secure Storage", 13, MUTED))
        brand.addLayout(words)
        brand.addStretch()
        side_layout.addLayout(brand)
        side_layout.addSpacing(28)
        for icon, title in self.NAV:
            button = QPushButton(title.replace("&", "&&"))
            button.setIcon(make_icon(icon, 22))
            button.setIconSize(QSize(22, 22))
            button.setObjectName("navButton")
            button.setFixedHeight(46)
            button.setProperty("active", False)
            side_layout.addWidget(button)
            side_layout.addSpacing(3)
            self.nav_buttons[title] = button
        side_layout.addStretch()
        status = QFrame()
        status.setObjectName("statusCard")
        status.setFixedHeight(70)
        status_row = QHBoxLayout(status)
        status_row.setContentsMargins(14, 8, 12, 8)
        status_icon = QLabel()
        status_icon.setPixmap(make_icon("usb", 28).pixmap(28, 28))
        status_row.addWidget(status_icon)
        status_text = QVBoxLayout()
        status_text.setSpacing(1)
        self.status_name = label("●  Vault Connected" if connected else "○  Vault Locked", 13,
                                 GREEN if connected else MUTED)
        self.status_detail = label("", 12, MUTED)
        status_text.addWidget(self.status_name)
        status_text.addWidget(self.status_detail)
        status_row.addLayout(status_text, 1)
        side_layout.addWidget(status)
        side_layout.addSpacing(10)
        self.lock_button = QPushButton("Lock Vault")
        self.lock_button.setObjectName("outline")
        self.lock_button.setToolTip("Close this vault now (Ctrl+L)")
        side_layout.addWidget(self.lock_button)
        self.stack = QStackedWidget()
        body.addWidget(self.stack, 1)
        self.pages = {}

    def add_page(self, name: str, page: QWidget):
        self.pages[name] = page
        self.stack.addWidget(page)
        self.nav_buttons[name].clicked.connect(lambda _=False, selected=name: self.show_page(selected))

    def show_page(self, name: str):
        if name not in self.pages:
            return
        self.stack.setCurrentWidget(self.pages[name])
        for icon, title in self.NAV:
            button = self.nav_buttons[title]
            button.setProperty("active", title == name)
            button.setIcon(make_icon(icon, 22, "#ffffff" if title == name else MUTED))
            button.style().unpolish(button)
            button.style().polish(button)


def content_page() -> tuple[QWidget, QVBoxLayout]:
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    page = QWidget()
    page.setObjectName("pageContent")
    layout = QVBoxLayout(page)
    layout.setContentsMargins(32, 26, 32, 28)
    layout.setSpacing(0)
    scroll.setWidget(page)
    return scroll, layout


def card() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(24, 20, 24, 20)
    layout.setSpacing(10)
    return frame, layout


def action_row(title: str, description: QLabel | str, button: QPushButton) -> QWidget:
    """One setting: what it does on the left, its button on the right."""
    row = QWidget()
    row.setObjectName("plainRow")
    cells = QHBoxLayout(row)
    cells.setContentsMargins(0, 4, 0, 4)
    cells.setSpacing(24)
    words = QVBoxLayout()
    words.setSpacing(3)
    words.addWidget(label(title, 15, bold=True))
    detail = label(description, 13, MUTED) if isinstance(description, str) else description
    detail.setWordWrap(True)
    # A long path must wrap or clip, never push the button off the page.
    detail.setMinimumWidth(1)
    words.addWidget(detail)
    cells.addLayout(words, 1)
    button.setMinimumWidth(210)
    cells.addWidget(button, 0, Qt.AlignmentFlag.AlignVCenter)
    return row


class Dashboard(QWidget):
    def __init__(self, on_view_all, on_file):
        super().__init__()
        self.on_file = on_file
        scroll, layout = content_page()
        host = QVBoxLayout(self)
        host.setContentsMargins(0, 0, 0, 0)
        host.addWidget(scroll)
        heading = QHBoxLayout()
        words = QVBoxLayout()
        self.welcome = label("Welcome Back", 28, bold=True)
        words.addWidget(self.welcome)
        words.addWidget(label("Your secure storage is ready", 15, MUTED))
        heading.addLayout(words)
        heading.addStretch()
        bell = QPushButton()
        bell.setIcon(make_icon("bell", 22))
        bell.setIconSize(QSize(22, 22))
        bell.setToolTip("Notifications are not available in this prototype")
        bell.clicked.connect(lambda: QMessageBox.information(
            self, "Safe Vault notifications", "Notifications are not available in this prototype."))
        bell.setFixedSize(46, 46)
        bell.setAccessibleName("Notifications")
        bell.setStyleSheet("border:1px solid #303d53;border-radius:13px;background:#172131;text-align:center;")
        heading.addWidget(bell)
        layout.addLayout(heading)
        layout.addSpacing(26)
        stats = QHBoxLayout()
        stats.setSpacing(20)
        storage, storage_layout = card()
        storage.setMinimumHeight(168)
        storage_row = QHBoxLayout()
        storage_row.setSpacing(16)
        storage_row.addWidget(IconBadge("storage"))
        text = QVBoxLayout()
        text.addWidget(label("Vault Storage", 14, MUTED))
        self.usage = label("—", 18, bold=True)
        text.addWidget(self.usage)
        self.free_space = label("", 13, MUTED)
        self.free_space.setWordWrap(True)
        text.addWidget(self.free_space)
        storage_row.addLayout(text, 1)
        storage_layout.addLayout(storage_row)
        progress = QHBoxLayout()
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setRange(0, 100)
        progress.addWidget(self.bar, 1)
        progress.setSpacing(12)
        self.percent = label("", 13, MUTED)
        progress.addWidget(self.percent)
        storage_layout.addLayout(progress)
        stats.addWidget(storage, 1)
        backup, backup_layout = card()
        backup.setMinimumHeight(168)
        backup_row = QHBoxLayout()
        backup_row.setSpacing(16)
        backup_row.addWidget(IconBadge("backup", MUTED))
        backup_text = QVBoxLayout()
        backup_text.addWidget(label("Last Backup", 14, MUTED))
        self.backup_status = label("No backup this session", 18, AMBER, True)
        self.backup_status.setWordWrap(True)
        backup_text.addWidget(self.backup_status)
        automatic = label("Automatic backup is not available yet", 13, MUTED)
        automatic.setWordWrap(True)
        backup_text.addWidget(automatic)
        backup_row.addLayout(backup_text, 1)
        backup_layout.addLayout(backup_row)
        stats.addWidget(backup, 1)
        layout.addLayout(stats)
        layout.addSpacing(20)
        files, files_layout = card()
        files_layout.setContentsMargins(24, 18, 24, 18)
        header = QHBoxLayout()
        document = QLabel()
        document.setPixmap(make_icon("document", 22, MUTED).pixmap(22, 22))
        header.addWidget(document)
        header.addWidget(label("Vault Files", 18, bold=True))
        header.addStretch()
        view = QPushButton("View All  →")
        view.setStyleSheet(f"color:{BLUE};font-size:15px;")
        view.clicked.connect(on_view_all)
        header.addWidget(view)
        files_layout.addLayout(header)
        files_layout.addSpacing(9)
        self.file_rows = QVBoxLayout()
        self.file_rows.setSpacing(0)
        files_layout.addLayout(self.file_rows)
        layout.addWidget(files)
        layout.addStretch()

    def update_data(self, root: Path, manifest: dict, backup_status: str | None,
                    display_name: str | None = None):
        self.welcome.setText(f"Welcome back, {display_name}!" if display_name else "Welcome Back")
        entries = manifest.get("files", {})
        self.usage.setText(f"{format_size(stored_size(manifest))} in this vault")
        try:
            disk = shutil.disk_usage(root.anchor or root)
        except OSError:
            disk = None
        if disk is not None and disk.total:
            percent = round((disk.total - disk.free) * 100 / disk.total)
            self.free_space.setText(f"{format_size(disk.free)} free of {format_size(disk.total)} on this drive")
            self.bar.setValue(percent)
            self.percent.setText(f"{percent}% full")
        else:
            self.free_space.setText("Drive capacity is unavailable")
            self.bar.setValue(0)
            self.percent.setText("")
        self.backup_status.setText(backup_status or "No backup this session")
        self.backup_status.setStyleSheet(
            f"color: {GREEN if backup_status else AMBER}; background: transparent; font-size: 18px;")
        while self.file_rows.count():
            item = self.file_rows.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        if not entries:
            self.file_rows.addWidget(label("No files in this vault yet. Use My Files to import one.", 14, MUTED))
            return
        visible = sorted(entries)[:5]
        for index, name in enumerate(visible):
            row = QWidget()
            row.setFixedHeight(58)
            cells = QHBoxLayout(row)
            cells.setContentsMargins(0, 2, 0, 2)
            extension, color = file_kind(name)
            badge = label(extension, 10, "white", True)
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            badge.setFixedSize(40, 36)
            badge.setStyleSheet(f"background:{color};border-radius:6px;color:white;font-size:10px;")
            cells.addWidget(badge)
            cells.addSpacing(12)
            detail = QVBoxLayout()
            detail.setSpacing(0)
            title = ElidedButton(name)
            title.setStyleSheet("font-size:14px;padding:0;")
            title.clicked.connect(lambda _=False, selected=name: self.on_file(selected))
            detail.addStretch()
            detail.addWidget(title)
            detail.addWidget(label(format_size(entries[name]["current"]["size"]), 13, MUTED))
            detail.addStretch()
            cells.addLayout(detail, 1)
            menu_button = QPushButton("•••")
            menu_button.setFixedSize(42, 36)
            menu_button.setToolTip("Open file actions in My Files")
            menu_button.setAccessibleName(f"Actions for {name}")
            menu_button.setStyleSheet("text-align:center;")
            menu_button.clicked.connect(lambda _=False, selected=name: self.on_file(selected))
            cells.addWidget(menu_button)
            self.file_rows.addWidget(row)
            if index < len(visible) - 1:
                separator = QFrame()
                separator.setFixedHeight(1)
                separator.setStyleSheet("background:#34435d;border:0;")
                self.file_rows.addWidget(separator)

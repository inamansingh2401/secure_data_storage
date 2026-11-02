"""Safe Vault desktop dashboard presentation widgets."""

from __future__ import annotations

import shutil
from pathlib import Path

from PySide6.QtCore import Qt, QSize, QTimer
from PySide6.QtGui import QColor, QFont, QIcon, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QMessageBox, QProgressBar,
                               QPushButton, QScrollArea, QStackedWidget,
                               QVBoxLayout, QWidget)


BLUE = "#2c9dff"
MUTED = "#b5c6e9"

STYLE = """
QWidget { color: #f5f7ff; font-family: 'Segoe UI'; }
QWidget#appRoot { background: #0b111c; }
QWidget#pageContent { background: #0b111c; }
QWidget#qt_scrollarea_viewport { background: #0b111c; }
QFrame#topBar { background: #0d141f; border-bottom: 1px solid #273246; }
QPushButton { border: 0; background: transparent; color: #f5f7ff; text-align: left; font-size: 16px; }
QPushButton:hover { color: #45aaff; }
QPushButton#windowControl { text-align: center; font-size: 20px; }
QPushButton#windowControl:hover { background: #1d2c40; color: white; }
QPushButton#closeControl { text-align: center; font-size: 21px; }
QPushButton#closeControl:hover { background: #b6424b; color: white; }
QPushButton#navButton { border-radius: 13px; color: #f1f4ff; padding: 10px 19px; text-align: left; font-size: 18px; }
QPushButton#navButton:hover { background: #1c2d45; color: white; }
QPushButton#navButton[active="true"] { background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #102d5c,stop:1 #1b65cf); border-left: 4px solid #35a8ff; }
QFrame#card { border: 1px solid #34435d; border-radius: 18px; background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #1a2536,stop:1 #111b2a); }
QFrame#authCard { border: 1px solid #26364c; border-radius: 14px; background: #0d1622; }
QRadioButton#authChoice { border: 1px solid #26364c; border-radius: 12px; background: #101a29; padding: 12px; font-size: 16px; }
QRadioButton#authChoice:checked { border-color: #328efa; background: #14233a; }
QPushButton#authDevice { border: 1px solid #26364c; border-radius: 12px; background: #101a29; padding: 12px; text-align: left; font-size: 15px; }
QPushButton#authDevice:hover { border-color: #328efa; }
QFrame#statusCard { border: 1px solid #34435d; border-radius: 16px; background: rgba(14,22,35,175); }
QPushButton#primary { background: #1768ce; border-radius: 10px; padding: 10px 16px; font-weight: 600; text-align: center; }
QPushButton#primary:hover { background: #2586ed; color: white; }
QPushButton#outline { border: 1px solid #34435d; border-radius: 10px; padding: 10px 16px; text-align: center; }
QPushButton#outline:hover { border-color: #2c9dff; }
QProgressBar { border: 0; border-radius: 7px; background: #394862; height: 14px; }
QProgressBar::chunk { background: #2c9dff; border-radius: 7px; }
QLineEdit, QComboBox { border: 1px solid #34435d; border-radius: 10px; background: #101a29; color: #f5f7ff; padding: 9px 12px; font-size: 15px; }
QLineEdit:focus, QComboBox:focus { border-color: #2c9dff; }
QComboBox QAbstractItemView { background: #172131; color: #f5f7ff; selection-background-color: #1b65cf; }
QScrollArea { border: 0; background: transparent; }
QScrollArea > QWidget > QWidget { background: transparent; }
QListWidget { border: 1px solid #34435d; border-radius: 12px; background: #101a29; padding: 10px; }
QListWidget::item { padding: 8px; }
QListWidget::item:selected { background: #1b65cf; border-radius: 6px; }
"""


def label(text: str, size: int = 16, color: str = "#f5f7ff", bold: bool = False) -> QLabel:
    item = QLabel(text)
    font = QFont("Segoe UI", size)
    font.setBold(bold)
    item.setFont(font)
    item.setStyleSheet(f"color: {color}; background: transparent;")
    return item


def format_size(size: int) -> str:
    value = float(max(0, size))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return "0 B"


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
    elif kind == "document":
        path = QPainterPath(); path.moveTo(10, 5); path.lineTo(30, 5)
        path.lineTo(39, 14); path.lineTo(39, 43); path.lineTo(10, 43)
        path.closeSubpath(); painter.drawPath(path)
        painter.drawLine(30, 5, 30, 14); painter.drawLine(30, 14, 39, 14)
    elif kind == "camera":
        painter.drawRoundedRect(5, 14, 38, 27, 4, 4)
        painter.drawRect(12, 8, 12, 6)
        painter.drawEllipse(18, 20, 13, 13)
    painter.end()
    return QIcon(canvas)


class IconBadge(QWidget):
    def __init__(self, kind: str, color: str = BLUE):
        super().__init__()
        self.kind, self.color = kind, color
        self.setFixedSize(79, 79)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        gradient = QLinearGradient(0, 0, 79, 79)
        gradient.setColorAt(0, QColor("#2d405b"))
        gradient.setColorAt(1, QColor("#1b2b42"))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(gradient)
        painter.drawEllipse(1, 1, 77, 77)
        make_icon(self.kind, 47, self.color).paint(painter, 16, 16, 47, 47)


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
        self._drag = None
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
            button.clicked.connect(action)
            row.addWidget(button)

    def toggle_maximize(self):
        self.window.showNormal() if self.window.isMaximized() else self.window.showMaximized()

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag = event.globalPosition().toPoint() - self.window.frameGeometry().topLeft()

    def mouseMoveEvent(self, event):
        if self._drag is not None and not self.window.isMaximized():
            self.window.move(event.globalPosition().toPoint() - self._drag)

    def mouseReleaseEvent(self, event):
        self._drag = None


class AuthShell(QWidget):
    """Centered, scrollable entry surface shared by login and first setup."""

    def __init__(self, window):
        super().__init__()
        self.setObjectName("appRoot")
        self.setStyleSheet(STYLE)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(TitleBar(window))
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        host = QWidget()
        host.setObjectName("pageContent")
        row = QHBoxLayout(host)
        row.setContentsMargins(20, 8, 20, 24)
        row.addStretch(1)
        panel = QFrame()
        panel.setObjectName("authCard")
        panel.setMaximumWidth(660)
        self.content = QVBoxLayout(panel)
        self.content.setContentsMargins(54, 24, 54, 30)
        self.content.setSpacing(9)
        row.addWidget(panel, 2, Qt.AlignmentFlag.AlignTop)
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
        self.setStyleSheet(STYLE)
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
        side.setFixedWidth(322)
        body.addWidget(side)
        side_layout = QVBoxLayout(side)
        side_layout.setContentsMargins(22, 40, 16, 48)
        side_layout.setSpacing(0)
        brand = QHBoxLayout()
        brand.setSpacing(14)
        brand.addWidget(Shield(76))
        words = QVBoxLayout()
        words.setSpacing(0)
        self.brand_label = label("Safe Vault", 22, bold=True)
        words.addWidget(self.brand_label)
        words.addWidget(label("Secure Storage", 13, MUTED))
        brand.addLayout(words)
        brand.addStretch()
        side_layout.addLayout(brand)
        side_layout.addSpacing(35)
        for icon, title in self.NAV:
            button = QPushButton(title.replace("&", "&&"))
            button.setIcon(make_icon(icon, 27))
            button.setIconSize(QSize(27, 27))
            button.setObjectName("navButton")
            button.setFixedHeight(57)
            button.setProperty("active", False)
            side_layout.addWidget(button)
            side_layout.addSpacing(3)
            self.nav_buttons[title] = button
        side_layout.addStretch()
        status = QFrame()
        status.setObjectName("statusCard")
        status.setFixedHeight(83)
        status_row = QHBoxLayout(status)
        status_row.setContentsMargins(22, 10, 12, 10)
        status_icon = QLabel()
        status_icon.setPixmap(make_icon("usb", 38).pixmap(38, 38))
        status_row.addWidget(status_icon)
        status_text = QVBoxLayout()
        status_text.setSpacing(1)
        self.status_name = label("●  Vault Connected" if connected else "○  Vault Locked", 13)
        self.status_detail = label("", 11, MUTED)
        status_text.addWidget(self.status_name)
        status_text.addWidget(self.status_detail)
        status_row.addLayout(status_text, 1)
        side_layout.addWidget(status)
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
            button.setIcon(make_icon(icon, 27, BLUE if title == name else MUTED))
            button.style().unpolish(button)
            button.style().polish(button)


def content_page() -> tuple[QWidget, QVBoxLayout]:
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    page = QWidget()
    page.setObjectName("pageContent")
    layout = QVBoxLayout(page)
    layout.setContentsMargins(35, 18, 24, 36)
    layout.setSpacing(0)
    scroll.setWidget(page)
    return scroll, layout


def card() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(27, 21, 27, 20)
    return frame, layout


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
        self.welcome = label("Welcome Back", 36, bold=True)
        words.addWidget(self.welcome)
        words.addWidget(label("Your secure storage is ready", 19, MUTED))
        heading.addLayout(words)
        heading.addStretch()
        bell = QPushButton()
        bell.setIcon(make_icon("bell", 31))
        bell.setIconSize(QSize(31, 31))
        bell.setToolTip("Notifications are not available in this prototype")
        bell.clicked.connect(lambda: QMessageBox.information(
            self, "Safe Vault notifications", "Notifications are not available in this prototype."))
        bell.setFixedSize(62, 62)
        bell.setStyleSheet("border:1px solid #303d53;border-radius:18px;background:#172131;font-size:29px;text-align:center;")
        heading.addWidget(bell)
        layout.addLayout(heading)
        layout.addSpacing(26)
        stats = QHBoxLayout()
        stats.setSpacing(28)
        storage, storage_layout = card()
        storage.setMinimumHeight(158)
        storage_row = QHBoxLayout()
        storage_row.addWidget(IconBadge("storage"))
        text = QVBoxLayout()
        text.addWidget(label("Vault Storage", 14, MUTED))
        self.usage = label("—", 20, bold=True)
        text.addWidget(self.usage)
        storage_row.addLayout(text)
        storage_row.addStretch()
        storage_layout.addLayout(storage_row)
        progress = QHBoxLayout()
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setRange(0, 100)
        progress.addWidget(self.bar, 1)
        self.percent = label("0%", 14, MUTED)
        progress.addWidget(self.percent)
        storage_layout.addLayout(progress)
        stats.addWidget(storage, 1)
        backup, backup_layout = card()
        backup.setMinimumHeight(158)
        backup_row = QHBoxLayout()
        backup_row.addWidget(IconBadge("backup", MUTED))
        backup_text = QVBoxLayout()
        backup_text.addWidget(label("Last Backup", 14, MUTED))
        self.backup_status = label("No backup this session", 18, BLUE, True)
        backup_text.addWidget(self.backup_status)
        backup_text.addWidget(label("●  Auto Backup: Not configured", 13, MUTED))
        backup_row.addLayout(backup_text)
        backup_row.addStretch()
        backup_layout.addLayout(backup_row)
        stats.addWidget(backup, 1)
        layout.addLayout(stats)
        layout.addSpacing(33)
        files, files_layout = card()
        files_layout.setContentsMargins(27, 21, 27, 40)
        header = QHBoxLayout()
        document = QLabel()
        document.setPixmap(make_icon("document", 29, MUTED).pixmap(29, 29))
        header.addWidget(document)
        header.addWidget(label("Vault Files", 24, bold=True))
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
        used = sum(max(0, entry.get("current", {}).get("size", 0)) for entry in entries.values())
        try:
            capacity = shutil.disk_usage(root.anchor or root).total
        except OSError:
            capacity = 0
        self.usage.setText(f"{format_size(used)} / {format_size(capacity)}" if capacity else format_size(used))
        percent = min(100, round(used * 100 / capacity)) if capacity else 0
        self.bar.setValue(percent)
        self.percent.setText(f"{percent}%")
        self.backup_status.setText(backup_status or "No backup this session")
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
            row.setFixedHeight(69)
            cells = QHBoxLayout(row)
            cells.setContentsMargins(0, 2, 0, 2)
            extension = Path(name).suffix.lstrip(".").upper()[:3] or "FILE"
            color = {"PDF":"#fc575b", "ZIP":"#ffc038", "DOC":"#2d9bff",
                     "XLS":"#28c982", "MP4":"#a359e9"}.get(extension, "#358af0")
            badge = label(extension, 10, "white", True)
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            badge.setFixedSize(42, 44)
            badge.setStyleSheet(f"background:{color};border-radius:6px;color:white;")
            cells.addWidget(badge)
            cells.addSpacing(22)
            detail = QVBoxLayout()
            title = QPushButton(name)
            title.setStyleSheet("font-size:15px;padding:0;")
            title.clicked.connect(lambda _=False, selected=name: self.on_file(selected))
            detail.addWidget(title)
            detail.addWidget(label(format_size(entries[name]["current"]["size"]), 13, MUTED))
            cells.addLayout(detail, 1)
            menu_button = QPushButton("•••")
            menu_button.setFixedSize(42, 36)
            menu_button.setToolTip("Open file actions in My Files")
            menu_button.clicked.connect(lambda _=False, selected=name: self.on_file(selected))
            cells.addWidget(menu_button)
            self.file_rows.addWidget(row)
            if index < len(visible) - 1:
                separator = QFrame()
                separator.setFixedHeight(1)
                separator.setStyleSheet("background:#34435d;border:0;")
                self.file_rows.addWidget(separator)

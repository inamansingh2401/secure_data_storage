"""Early Windows desktop shell for the experimental encrypted container."""

from __future__ import annotations

import base64
import ctypes
import hmac
import shutil
import sys
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QEvent, QSize, QThread, QTimer, Qt, Signal
from PySide6.QtGui import QIcon, QKeySequence, QPixmap, QShortcut
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QFileDialog, QGridLayout, QHBoxLayout, QInputDialog, QLineEdit,
    QListWidgetItem, QMainWindow, QMessageBox, QPushButton, QRadioButton, QStackedWidget,
    QVBoxLayout, QWidget,
)

from .engine import (Container, ContainerError, MAX_PASSWORD, MIN_PASSWORD, OperationCancelled,
                     check_new_password)
from .arrival import ArrivalCorrelation
from .bulk_import import plan_folder
from .device_events import WindowsVolumeFilter
from .dashboard_ui import (AuthShell, Dashboard, DETAIL_ROLE, DriveCombo, EdgeGrip, ProgressBox, RED,
                           STYLE, Shell, Shield, VaultList, action_row, card, content_page,
                           format_size, label, make_icon, MUTED)
from .host_binding import HostBindingStore, binding_for, removable_volume_guid
from .lock_state import LockMarkers
from .session import SessionGuard
from .service_ipc import ServiceEventServer, running_service_pid
from .usb_discovery import DriveVault, inspect_drive, removable_drives


class _Job(QThread):
    """Run one storage operation off the UI thread."""

    progressed = Signal(int)

    def __init__(self, work, vault: Container | None):
        super().__init__()
        self.work, self.vault = work, vault
        self.result = self.error = None
        self.cancelled = False
        self._percent = -1

    def run(self):
        try:
            self.result = self.work(self._report)
        except BaseException as exc:  # Re-raised on the UI thread by _run().
            self.error = exc

    def _report(self, done: int, total: int):
        if self.cancelled:
            raise OperationCancelled("Cancelled")
        if self.vault is not None and self.vault.closed:
            raise ContainerError("Session is locked")
        percent = min(100, done * 100 // total) if total else 100
        if percent != self._percent:
            self._percent = percent
            self.progressed.emit(percent)

    def cancel(self):
        self.cancelled = True


class VaultWindow(QMainWindow):
    LOCKED_EARLY = "The vault locked before this finished. Unlock it and try again."
    INDEX_WARNING = ("One of this vault's two index copies is damaged. The most recent changes may be "
                     "missing. Check your files against a backup before you make changes.")

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Safe Vault")
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.FramelessWindowHint)
        # Styling the window (not each page) also themes its dialogs.
        self.setStyleSheet(STYLE)
        self.setMinimumSize(960, 600)
        screen = QApplication.primaryScreen().availableGeometry()
        self.resize(max(960, min(1280, screen.width() - 40)), max(600, min(820, screen.height() - 40)))
        self.grips = EdgeGrip.install(self)
        QShortcut(QKeySequence("Ctrl+L"), self, activated=self._lock_shortcut)
        self.vault: Container | None = None
        self.root: Path | None = None
        self.guard: SessionGuard | None = None
        self.opened_with_recovery = False
        self._job: _Job | None = None
        self.lock_markers = LockMarkers()
        self.auto_unlocked = False
        self.auto_service_pid: int | None = None
        self._last_backup_status: str | None = None
        self.arrivals = ArrivalCorrelation()
        self.timer = QTimer(self)
        self.timer.setInterval(5 * 60 * 1000)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.lock)
        self.device_timer = QTimer(self)
        self.device_timer.setInterval(500)
        self.device_timer.timeout.connect(self._check_container)
        self.usb_timer = QTimer(self)
        self.usb_timer.setInterval(2000)
        self.usb_timer.timeout.connect(self._refresh_usb)
        QApplication.instance().installEventFilter(self)
        self.volume_filter = WindowsVolumeFilter(self._on_volume_event)
        QApplication.instance().installNativeEventFilter(self.volume_filter)
        self.service_events = ServiceEventServer(self)
        self.service_events.device_event.connect(self._on_service_event)
        self._show_locked()
        self.usb_timer.start()

    def eventFilter(self, obj, event):
        if self.vault and self._job is None and event.type() in (QEvent.Type.MouseButtonPress, QEvent.Type.KeyPress):
            self.timer.start()
        return super().eventFilter(obj, event)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._place_grips()

    def _place_grips(self):
        for grip in self.grips:
            grip.place()

    def _lock_shortcut(self):
        if self.vault is not None:
            self.lock()

    def _open_vault(self) -> Container:
        """Return the open vault; it can lock while a dialog is waiting for input."""
        if self.vault is None:
            raise ContainerError(self.LOCKED_EARLY)
        return self.vault

    @contextmanager
    def _busy(self):
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            yield
        finally:
            QApplication.restoreOverrideCursor()

    def _run(self, title: str, work, vault: Container | None):
        """Run work(progress) in the background behind a progress window.

        Returns its result or raises its error. Pass the vault it uses, so that
        locking stops the work. The window stays responsive, so USB removal is
        still handled at once.
        """
        if self._job is not None:
            raise ContainerError("Another operation is still running")
        job = self._job = _Job(work, vault)
        box = ProgressBox(self, title, job.cancel)
        job.progressed.connect(box.set_percent)
        job.finished.connect(box.accept)
        idle_lock = self.timer.isActive()
        self.timer.stop()  # Working is not idling; the countdown restarts afterwards.
        try:
            job.start()
            # Most small files finish within this time, so no window flashes up.
            if not job.wait(200):
                box.exec()
                job.wait()
        finally:
            self._job = None
            box.deleteLater()
            if idle_lock and self.vault is not None:
                self.timer.start()
        if job.error is not None:
            if (vault is not None and vault.closed and isinstance(job.error, (ContainerError, OSError)) and
                    not isinstance(job.error, OperationCancelled)):
                raise ContainerError(self.LOCKED_EARLY) from job.error
            raise job.error
        return job.result

    def _password(self, title: str) -> str | None:
        value, ok = QInputDialog.getText(self, "Safe Vault", title, QLineEdit.EchoMode.Password)
        return value if ok else None

    def _show_recovery_key(self, title: str, message: str, recovery: str):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setText(message)
        box.setInformativeText(recovery)
        box.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        box.setStandardButtons(QMessageBox.StandardButton.Ok)
        box.setWindowFlag(Qt.WindowType.WindowCloseButtonHint, False)
        saved = QCheckBox("I have saved this key outside the USB drive")
        box.setCheckBox(saved)
        done = box.button(QMessageBox.StandardButton.Ok)
        done.setText("Continue")
        done.setEnabled(False)
        saved.toggled.connect(done.setEnabled)
        box.exec()

    def _error(self, exc: Exception):
        if isinstance(exc, OperationCancelled):
            return  # The user asked for this; nothing was changed.
        QMessageBox.warning(self, "Safe Vault", str(exc))

    def _show_locked(self):
        self._chosen_vault: tuple[Path, Path] | None = None
        shell = AuthShell(self)
        panel_layout = shell.content
        panel_layout.addWidget(Shield(46), alignment=Qt.AlignmentFlag.AlignHCenter)
        panel_layout.addSpacing(4)
        self.usb_status = label("Looking for a removable drive…", 14, MUTED)
        self.usb_status.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.usb_status.setWordWrap(True)
        panel_layout.addWidget(self.usb_status)
        drive_row = QHBoxLayout()
        self.drive_select = DriveCombo()
        self.drive_select.setAccessibleName("USB drive")
        self.drive_select.setPlaceholderText("No USB drive connected")
        self.drive_select.currentIndexChanged.connect(self._select_usb)
        drive_row.addWidget(self.drive_select, 1)
        refresh = QPushButton("Refresh drives")
        refresh.setObjectName("outline")
        refresh.clicked.connect(self._rescan_usb)
        drive_row.addWidget(refresh)
        panel_layout.addLayout(drive_row)
        self.auth_pages = QStackedWidget()
        waiting = QWidget()
        waiting_layout = QVBoxLayout(waiting)
        hint = label("Safe Vault checks for new drives automatically.", 13, MUTED)
        hint.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        waiting_layout.addWidget(hint)
        self.auth_pages.addWidget(waiting)
        login = QWidget()
        login_layout = QVBoxLayout(login)
        login_layout.setContentsMargins(0, 0, 0, 0)
        login_layout.setSpacing(10)
        login_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        title = label("Unlock Vault", 26, bold=True)
        title.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        login_layout.addWidget(title)
        modes = QHBoxLayout()
        modes.setSpacing(10)
        self.login_passphrase_mode = QRadioButton("Passphrase")
        self.login_passphrase_mode.setObjectName("authChoice")
        self.login_passphrase_mode.setChecked(True)
        self.login_passphrase_mode.clicked.connect(self._set_login_mode)
        modes.addWidget(self.login_passphrase_mode, 1)
        self.login_recovery_mode = QRadioButton("Recovery Key")
        self.login_recovery_mode.setObjectName("authChoice")
        self.login_recovery_mode.clicked.connect(self._set_login_mode)
        modes.addWidget(self.login_recovery_mode, 1)
        login_layout.addLayout(modes)
        self.login_credential_label = label("PASSPHRASE", 13, MUTED, True)
        login_layout.addWidget(self.login_credential_label)
        self.login_password = self._input("Enter your passphrase", secret=True)
        self.login_password.returnPressed.connect(self.unlock_selected_usb)
        login_layout.addWidget(self.login_password)
        self.login_error = label("", 13, RED)
        self.login_error.setWordWrap(True)
        self.login_error.hide()
        login_layout.addWidget(self.login_error)
        self.login_action = QPushButton("Unlock")
        self.login_action.setObjectName("primary")
        self.login_action.clicked.connect(self.unlock_selected_usb)
        login_layout.addWidget(self.login_action)
        divider = label("or", 13, MUTED)
        divider.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        login_layout.addWidget(divider)
        trusted = QPushButton("  Unlock with This Trusted Laptop")
        trusted.setIcon(make_icon("laptop", 24))
        trusted.setIconSize(QSize(24, 24))
        trusted.setToolTip("No passphrase needed if this laptop is registered in the vault's Settings")
        trusted.setObjectName("authDevice")
        trusted.clicked.connect(self.unlock_trusted_usb)
        login_layout.addWidget(trusted)
        self.auth_pages.addWidget(login)
        signup = QWidget()
        signup_layout = QVBoxLayout(signup)
        signup_layout.setContentsMargins(0, 0, 0, 0)
        signup_layout.setSpacing(10)
        signup_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        heading = label("Set up your vault", 26, bold=True)
        heading.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        signup_layout.addWidget(heading)
        subtitle = label("Existing files on this USB drive stay untouched.", 14, MUTED)
        subtitle.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        signup_layout.addWidget(subtitle)
        signup_layout.addSpacing(4)
        self.signup_vault_name = self._input("My Vault")
        self.signup_vault_name.setText("My Vault")
        self.signup_name = self._input("Your name")
        self.signup_password = self._input(f"{MIN_PASSWORD}–{MAX_PASSWORD} characters", secret=True)
        self.signup_confirm = self._input("Type it again", secret=True)
        self.signup_email = self._input("you@example.com")
        self.signup_phone = self._input("Contact number")
        self.signup_organization = self._input("Business / organisation")

        def field_grid(target, *fields):
            grid = QGridLayout()
            grid.setHorizontalSpacing(14)
            grid.setVerticalSpacing(6)
            for position, (title, field) in enumerate(fields):
                row, column = position // 2 * 2, position % 2
                caption = label(title, 13, MUTED, True)
                caption.setBuddy(field)
                grid.addWidget(caption, row, column)
                grid.addWidget(field, row + 1, column)
                grid.setColumnStretch(column, 1)
            target.addLayout(grid)

        field_grid(signup_layout, ("Vault name *", self.signup_vault_name), ("Full name *", self.signup_name),
                   ("Passphrase *", self.signup_password), ("Confirm passphrase *", self.signup_confirm))
        signup_layout.addSpacing(6)
        self.profile_toggle = QCheckBox("Add profile details (optional)")
        signup_layout.addWidget(self.profile_toggle)
        required_layout = signup_layout
        profile = QWidget()
        profile.setObjectName("plainRow")
        signup_layout = QVBoxLayout(profile)
        signup_layout.setContentsMargins(0, 0, 0, 0)
        signup_layout.setSpacing(10)
        private = label("Stored only inside the encrypted vault.", 13, MUTED)
        signup_layout.addWidget(private)
        self.signup_photo = b""
        self.photo_preview = label("", 24, MUTED)
        self.photo_preview.setFixedSize(56, 56)
        self.photo_preview.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.photo_preview.setStyleSheet("background:#303d53;border-radius:28px;")
        self.photo_preview.setPixmap(make_icon("camera", 30).pixmap(30, 30))
        photo_row = QHBoxLayout()
        photo_row.setSpacing(14)
        photo_row.addWidget(self.photo_preview)
        photo_button = QPushButton("Choose photo…")
        photo_button.setObjectName("outline")
        photo_button.clicked.connect(self.choose_profile_photo)
        photo_row.addWidget(photo_button)
        photo_row.addWidget(label("PNG or JPEG, up to 256 KB", 13, MUTED))
        photo_row.addStretch()
        signup_layout.addLayout(photo_row)
        field_grid(signup_layout, ("Email", self.signup_email), ("Contact number", self.signup_phone),
                   ("Business / organisation", self.signup_organization))
        signup_layout = required_layout
        signup_layout.addWidget(profile)
        profile.hide()

        def show_profile(visible: bool):
            profile.setVisible(visible)
            self._show_auth_page(2)

        self.profile_toggle.toggled.connect(show_profile)
        self.signup_trust = QCheckBox("Unlock automatically on this laptop")
        signup_layout.addWidget(self.signup_trust)
        notice = label("Leave this off on a shared computer. You can change it later in Settings.", 13, MUTED)
        notice.setWordWrap(True)
        signup_layout.addWidget(notice)
        signup_button = QPushButton("Create Vault")
        signup_button.setObjectName("primary")
        signup_button.clicked.connect(self.setup_selected_usb)
        signup_layout.addWidget(signup_button)
        signup_layout.addWidget(self._button("Open an Existing Vault Instead", self.open_container))
        self.auth_pages.addWidget(signup)
        unavailable = QWidget()
        unavailable_layout = QVBoxLayout(unavailable)
        unavailable_layout.setContentsMargins(0, 0, 0, 0)
        unavailable_layout.setSpacing(12)
        self.usb_unavailable = label("", 15, MUTED)
        self.usb_unavailable.setWordWrap(True)
        self.usb_unavailable.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        unavailable_layout.addWidget(self.usb_unavailable)
        choose = QPushButton("Choose Existing Vault Folder")
        choose.setObjectName("outline")
        choose.clicked.connect(self.open_container)
        unavailable_layout.addWidget(choose)
        self.auth_pages.addWidget(unavailable)
        panel_layout.addWidget(self.auth_pages)
        self.shell = shell
        self.setCentralWidget(shell)
        self._place_grips()
        self._refresh_usb()

    @staticmethod
    def _input(placeholder: str, secret: bool = False) -> QLineEdit:
        field = QLineEdit()
        field.setPlaceholderText(placeholder)
        field.setMinimumHeight(42)
        if secret:
            field.setEchoMode(QLineEdit.EchoMode.Password)
            reveal = field.addAction(make_icon("eye", 20), QLineEdit.ActionPosition.TrailingPosition)
            reveal.setCheckable(True)
            reveal.setToolTip("Show or hide")

            def show_text(visible: bool):
                field.setEchoMode(QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password)
                reveal.setIcon(make_icon("eye-off" if visible else "eye", 20))

            reveal.toggled.connect(show_text)
        return field

    def _set_login_mode(self):
        recovery = self.login_recovery_mode.isChecked()
        self.login_password.clear()
        self.login_error.hide()
        self.login_credential_label.setText("RECOVERY KEY" if recovery else "PASSPHRASE")
        self.login_password.setPlaceholderText("Enter your saved recovery key" if recovery else "Enter your passphrase")
        self.login_password.setFocus()
        self._show_auth_page(1)

    def _show_login_error(self, message: str):
        self.login_error.setText(message)
        self.login_error.show()
        # Regrow the page now; otherwise the message is squeezed until the next refresh.
        self._show_auth_page(1)

    def choose_profile_photo(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose a profile photo", "", "Images (*.png *.jpg *.jpeg)")
        if not path:
            return
        try:
            if Path(path).stat().st_size > 256 * 1024:
                raise ContainerError("Choose a PNG or JPEG photo under 256 KB")
            data = Path(path).read_bytes()
            pixmap = QPixmap()
            if not pixmap.loadFromData(data) or not (data.startswith(b"\x89PNG\r\n\x1a\n") or data.startswith(b"\xff\xd8\xff")):
                raise ContainerError("Choose a valid PNG or JPEG photo")
            self.signup_photo = data
            self.photo_preview.setPixmap(pixmap.scaled(40, 40, Qt.AspectRatioMode.KeepAspectRatio,
                                                      Qt.TransformationMode.SmoothTransformation))
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def _rescan_usb(self):
        """Refresh on request, forgetting a vault folder picked by hand."""
        self._chosen_vault = None
        self._refresh_usb()

    def _refresh_usb(self):
        if self.vault is not None or not hasattr(self, "drive_select"):
            return
        selected = self.drive_select.currentData()
        drives = removable_drives()
        shown = [self.drive_select.itemData(index) for index in range(self.drive_select.count())]
        # Rebuild only on a real change so the two-second poll cannot close an open list.
        if shown != [str(drive) for drive in drives]:
            self.drive_select.blockSignals(True)
            self.drive_select.clear()
            for drive in drives:
                self.drive_select.addItem(str(drive), str(drive))
            # With a placeholder set, Qt no longer selects the first drive by itself.
            index = self.drive_select.findData(selected) if selected is not None else -1
            if drives:
                self.drive_select.setCurrentIndex(max(0, index))
            self.drive_select.blockSignals(False)
        self.drive_select.setEnabled(bool(drives))
        self._select_usb()

    def _select_usb(self):
        path = self.drive_select.currentData()
        self.selected_usb: DriveVault | None = inspect_drive(Path(path)) if path else None
        if self.selected_usb is not None and self._chosen_vault is not None:
            chosen_drive, chosen = self._chosen_vault
            if chosen_drive == self.selected_usb.drive and (chosen / "header.json").is_file():
                self.selected_usb = replace(self.selected_usb, vaults=(chosen,), can_create=False)
        identity = (path, self.selected_usb.vaults if self.selected_usb else ())
        if identity != getattr(self, "_auth_drive_identity", None):
            self.login_password.clear()
            self.signup_password.clear()
            self.signup_confirm.clear()
            self._auth_drive_identity = identity
        if self.selected_usb is None:
            self.usb_status.setText("Plug in a USB drive to continue")
            self._show_auth_page(0)
            return
        drive = self.selected_usb
        if len(drive.vaults) == 1:
            self.usb_status.setText(f"Vault found: {drive.vaults[0]}")
            self._show_auth_page(1)
        elif drive.vaults:
            self.usb_status.setText(f"Multiple vault folders found on {drive.drive}")
            self.usb_unavailable.setText("Choose which vault folder to open. No new vault will be created on this drive.")
            self._show_auth_page(3)
        elif drive.can_create:
            self.usb_status.setText(f"No vault found on {drive.drive}. Ready for first-time setup.")
            self._show_auth_page(2)
        else:
            self.usb_status.setText(f"Cannot safely set up {drive.drive}")
            self.usb_unavailable.setText("The drive could not be fully checked or a SafeVault folder already exists. No files were changed.")
            self._show_auth_page(3)

    def _show_auth_page(self, index: int):
        changed = self.auth_pages.currentIndex() != index
        self.auth_pages.setCurrentIndex(index)
        page = self.auth_pages.currentWidget()
        height = page.sizeHint().height()
        if page.layout().hasHeightForWidth() and self.auth_pages.width() > 200:
            height = max(height, page.layout().heightForWidth(self.auth_pages.width()))
        self.auth_pages.setFixedHeight(height + 8)
        if changed and index == 1:
            self.login_password.setFocus()

    @staticmethod
    def _button(text: str, action, style: str = "outline") -> QPushButton:
        button = QPushButton(text)
        button.setObjectName(style)
        button.clicked.connect(lambda _checked=False: action())
        return button

    @staticmethod
    def _page_heading(layout: QVBoxLayout, title: str, subtitle: str):
        layout.addWidget(label(title, 26, bold=True))
        layout.addSpacing(4)
        detail = label(subtitle, 14, MUTED)
        detail.setWordWrap(True)
        layout.addWidget(detail)
        layout.addSpacing(20)

    def _update_actions(self, *_):
        """Enable buttons only when they have something to act on."""
        item = self.files.currentItem()
        for button in self.file_actions:
            button.setEnabled(item is not None and not item.text().endswith("/"))
        for button in (self.restore_trash_button, self.delete_trash_button):
            button.setEnabled(self.trash_items.currentItem() is not None)
        self.empty_trash_button.setEnabled(self.trash_items.count() > 0)
        self.restore_version_button.setEnabled(self.version_items.currentItem() is not None)

    def _show_open(self):
        shell = Shell(self, connected=True)
        shell.lock_button.clicked.connect(self.lock)
        shell.brand_label.setText(self.vault.profile().get("vault_name", "Safe Vault"))
        shell.brand_label.setWordWrap(True)
        self.dashboard = Dashboard(lambda: shell.show_page("My Files"), self._open_file_in_list)
        shell.add_page("Dashboard", self.dashboard)
        files_page, files_layout = content_page()
        self._page_heading(files_layout, "My Files", "Manage encrypted files inside this vault")
        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.file_actions = []
        for text, action in (("Import Files", self.import_file), ("Import Folder", self.import_folder),
                             ("New Folder", self.new_folder),
                             ("Export", self.export_file), ("Rename", self.rename_file),
                             ("Move to Recycle Bin", self.trash_file)):
            button = self._button(text, action, "primary" if text == "Import Files" else "outline")
            button.setStyleSheet("padding-left:11px;padding-right:11px;")
            actions.addWidget(button)
            if action not in (self.import_file, self.import_folder, self.new_folder):
                self.file_actions.append(button)
        actions.addStretch()
        files_layout.addLayout(actions)
        files_layout.addSpacing(14)
        self.files = VaultList("No files yet. Choose Import Files or Import Folder to encrypt your first ones.")
        self.files.setMinimumHeight(180)
        self.files.currentItemChanged.connect(self._update_actions)
        files_layout.addWidget(self.files, 1)
        files_layout.addSpacing(20)
        bin_heading = QHBoxLayout()
        bin_heading.addWidget(label("Recycle Bin", 18, bold=True))
        bin_heading.addStretch()
        self.restore_trash_button = self._button("Restore Selected File", self.restore_trash_file)
        self.delete_trash_button = self._button("Delete Permanently", self.delete_trash_file, "danger")
        self.empty_trash_button = self._button("Empty Recycle Bin", self.empty_trash, "danger")
        bin_heading.setSpacing(8)
        for button in (self.restore_trash_button, self.delete_trash_button, self.empty_trash_button):
            bin_heading.addWidget(button)
        files_layout.addLayout(bin_heading)
        files_layout.addSpacing(10)
        self.trash_items = VaultList("Recycle Bin is empty.")
        self.trash_items.setFixedHeight(102)
        self.trash_items.currentItemChanged.connect(self._update_actions)
        files_layout.addWidget(self.trash_items)
        shell.add_page("My Files", files_page)

        versions_page, versions_layout = content_page()
        self._page_heading(versions_layout, "Versions",
                           "Restore an earlier version. The current one stays in history.")
        self.version_items = VaultList(
            "No saved versions yet. Import a file again under the same name to create one.")
        self.version_items.setMinimumHeight(220)
        self.version_items.currentItemChanged.connect(self._update_actions)
        versions_layout.addWidget(self.version_items, 1)
        versions_layout.addSpacing(14)
        version_actions = QHBoxLayout()
        version_actions.addStretch()
        self.restore_version_button = self._button("Restore Selected Version",
                                                   self.restore_selected_version, "primary")
        version_actions.addWidget(self.restore_version_button)
        versions_layout.addLayout(version_actions)
        shell.add_page("Versions", versions_page)

        backup_page, backup_layout = content_page()
        self._page_heading(backup_layout, "Backup & Recovery",
                           "Keep an encrypted copy somewhere other than this USB drive")
        backup_card, backup_card_layout = card()
        self.backup_page_status = label("No backup this session", 13, MUTED)
        backup_card_layout.addWidget(action_row(
            "Back up this vault", self.backup_page_status,
            self._button("Create Backup", self.backup, "primary")))
        backup_card_layout.addWidget(action_row(
            "Check for damage", "Reads every current, saved, and recycled file.",
            self._button("Verify Vault Integrity", self.verify_vault)))
        backup_card_layout.addWidget(action_row(
            "Restore a backup", "Needs the backup's passphrase and recovery key. This vault is not changed.",
            self._button("Restore Backup to New Folder", self.restore_backup)))
        backup_layout.addWidget(backup_card)
        backup_layout.addStretch()
        shell.add_page("Backup & Recovery", backup_page)

        activity_page, activity_layout = content_page()
        self._page_heading(activity_layout, "Activity Logs", "Planned: a history of sign-ins and exports")
        activity_card, activity_card_layout = card()
        activity_card_layout.addWidget(label("Activity history is not available in this prototype.", 15, MUTED))
        activity_layout.addWidget(activity_card)
        activity_layout.addStretch()
        shell.add_page("Activity Logs", activity_page)

        settings_page, settings_layout = content_page()
        self._page_heading(settings_layout, "Settings", "Credentials, trusted laptop, and session")
        vault_card, vault_layout = card()
        # Zero-width spaces let a long path wrap at its folders.
        self.settings_path = label(str(self.root).replace("\\", "\\\u200b"), 13, MUTED)
        vault_layout.addWidget(action_row("Vault location", self.settings_path,
                                          self._button("Lock Vault", self.lock)))
        settings_layout.addWidget(vault_card)
        settings_layout.addSpacing(16)
        credentials_card, credentials_layout = card()
        credentials_layout.addWidget(label("Credentials", 18, bold=True))
        credentials_layout.addWidget(action_row(
            "Passphrase", "If you forgot it, unlock with your recovery key to set a new one.",
            self._button("Change Passphrase", self.change_passphrase)))
        credentials_layout.addWidget(action_row(
            "Recovery key", "Replaces the current key. A vault allows this three times.",
            self._button("Generate New Recovery Key", self.rotate_recovery_key)))
        settings_layout.addWidget(credentials_card)
        settings_layout.addSpacing(16)
        host_card, host_layout = card()
        host_layout.addWidget(label("Trusted laptop", 18, bold=True))
        self.settings_host_status = label("Checking host registration", 13, MUTED)
        host_layout.addWidget(action_row(
            "Automatic unlock", self.settings_host_status,
            self._button("Register This Laptop", self.register_trusted_host, "primary")))
        host_layout.addWidget(action_row(
            "Remove trust", "Requires your passphrase and recovery key. Encrypted files are kept.",
            self._button("Revoke Trusted Laptop", self.revoke_trusted_host, "danger")))
        settings_layout.addWidget(host_card)
        settings_layout.addStretch()
        shell.add_page("Settings", settings_page)
        shell.show_page("Dashboard")
        self.shell = shell
        self.setCentralWidget(shell)
        self._place_grips()
        self._refresh()
        self.lock_markers.discard(self.vault.cid.hex())
        self.timer.start()
        self.device_timer.start()
        if self.vault.index_damaged:
            QMessageBox.warning(self, "Safe Vault", self.INDEX_WARNING)

    def _check_container(self):
        if self.auto_unlocked and running_service_pid() != self.auto_service_pid:
            self.lock()
            QMessageBox.warning(self, "Safe Vault", "The Safe Vault device service stopped, so the vault was locked.")
            return
        if self.guard is not None and not self.guard.check():
            self.lock()
            QMessageBox.warning(self, "Safe Vault", "The USB drive was disconnected or the vault folder changed, so the vault was locked.")

    def _on_volume_event(self, action: str, drives: frozenset[str]):
        if self.vault is None:
            self._auth_drive_identity = None
            QTimer.singleShot(0, self._refresh_usb)
        for drive in self.arrivals.volume_event(action, drives):
            QTimer.singleShot(0, lambda selected=drive: self._try_auto_unlock(selected))
        if action != "removal" or self.root is None or self.vault is None:
            return
        drive = self.guard.root.drive if self.guard is not None else self.root.drive
        if len(drive) == 2 and drive[1] == ":" and drive[0].upper() in drives:
            # Invalidate the key before returning to Qt's message loop.
            self.vault.close()
            QTimer.singleShot(0, self._finish_volume_lock)

    def _on_service_event(self, action: str):
        if self.vault is None:
            QTimer.singleShot(0, self._refresh_usb)
        for drive in self.arrivals.service_event(action):
            QTimer.singleShot(0, lambda selected=drive: self._try_auto_unlock(selected))
        if action == "removal" and self.guard is not None:
            self._check_container()

    def _try_auto_unlock(self, drive: str):
        service_pid = running_service_pid()
        if self.vault is not None or not self.service_events.available or service_pid is None:
            return
        vault = None
        try:
            matches = [(binding, path) for binding in HostBindingStore().bindings()
                       if (path := binding.path_on_drive(drive)) is not None]
            if len(matches) != 1:
                return
            binding, path = matches[0]
            vault = Container._unlock_registered_host(path)
            if (vault.cid.hex() != binding.container_id or
                    vault.header["host"]["registration_id"] != binding.registration_id or
                    running_service_pid() != service_pid or not vault.guard.check()):
                vault.close()
                return
            self.vault, self.root, self.guard = vault, path, vault.guard
            self.auto_unlocked = True
            self.auto_service_pid = service_pid
            self._show_open()
        except Exception:
            if vault is not None:
                vault.close()
            if self.vault is vault and vault is not None:
                self.vault = self.root = self.guard = None
                self.auto_unlocked = False
                self.auto_service_pid = None
                self._show_locked()
            # A missing or damaged binding follows the ordinary password flow.
            return

    def _finish_volume_lock(self):
        if self.vault is not None:
            self.lock()
            QMessageBox.warning(self, "Safe Vault", "The USB drive was removed, so the vault was locked.")

    def _refresh(self):
        manifest = self.vault._manifest()
        current = self.files.currentItem()
        selected = current.text() if current else None
        self.files.clear()
        for folder in sorted(manifest.get("folders", [])):
            self._add_row(self.files, folder + "/", "Folder")
        for name, entry in sorted(manifest["files"].items()):
            self._add_row(self.files, name, format_size(entry["current"]["size"]))
        for item in self.files.findItems(selected, Qt.MatchFlag.MatchExactly) if selected else ():
            self.files.setCurrentItem(item)
        self.trash_items.clear()
        for item_id, name in sorted(self.vault.list_trash().items(), key=lambda pair: pair[1]):
            size = manifest["trash"][item_id]["file"]["current"]["size"]
            self._add_row(self.trash_items, name, format_size(size), item_id)
        self.dashboard.update_data(self.root, manifest, self._last_backup_status,
                                   manifest.get("display_name"))
        self.shell.status_detail.setText(self.root.name)
        self.backup_page_status.setText(self._last_backup_status or "No backup this session")
        host = self.vault.header.get("host")
        if isinstance(host, dict):
            try:
                bound = any(binding.container_id == self.vault.cid.hex() and
                            binding.registration_id == host.get("registration_id")
                            for binding in HostBindingStore().bindings(strict=True))
                self.settings_host_status.setText(
                    ("Ready for automatic unlock on reconnect" if running_service_pid() is not None
                     else "Registered; device service is not running") if bound else
                    "Registered in vault; local USB binding is missing")
            except (ContainerError, OSError):
                self.settings_host_status.setText("Local host binding is unavailable")
        else:
            self.settings_host_status.setText("This laptop is not registered")
        self.version_items.clear()
        for name, entry in sorted(manifest["files"].items()):
            for index, version in enumerate(entry.get("history", [])):
                self._add_row(self.version_items, f"{name}  ·  Saved version {index + 1}",
                              format_size(version["size"]), (name, index))
        self._update_actions()

    @staticmethod
    def _add_row(target: VaultList, text: str, detail: str, data=None):
        item = QListWidgetItem(text)
        item.setToolTip(text)
        item.setData(DETAIL_ROLE, detail)
        if data is not None:
            item.setData(Qt.ItemDataRole.UserRole, data)
        target.addItem(item)

    def _open_file_in_list(self, name: str):
        self.shell.show_page("My Files")
        matches = self.files.findItems(name, Qt.MatchFlag.MatchExactly)
        if matches:
            self.files.setCurrentItem(matches[0])

    def _recovery_key(self) -> str | None:
        value, ok = QInputDialog.getText(self, "Safe Vault", "Recovery key",
                                         QLineEdit.EchoMode.Password)
        return value if ok else None

    def change_passphrase(self):
        if self.opened_with_recovery:
            recovery = self._recovery_key()
            if recovery is not None:
                self._set_new_passphrase(recovery)
            return
        current = self._password("Current passphrase")
        if current is None:
            return
        new = self._new_passphrase()
        if new is None:
            return
        try:
            with self._busy():
                self._open_vault().change_password(current, new)
            QMessageBox.information(self, "Safe Vault", "Passphrase changed. Use the new passphrase at next unlock.")
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def _new_passphrase(self) -> str | None:
        new = self._password(f"New passphrase ({MIN_PASSWORD}–{MAX_PASSWORD} characters)")
        if new is None:
            return None
        confirmation = self._password("Confirm new passphrase")
        if confirmation is None:
            return None
        if new != confirmation:
            self._error(ContainerError("Passphrases do not match"))
            return None
        return new

    def _set_new_passphrase(self, recovery: str):
        new = self._new_passphrase()
        if new is None:
            return
        try:
            with self._busy():
                self._open_vault().reset_password(recovery, new)
            self.opened_with_recovery = False
            QMessageBox.information(self, "Safe Vault", "New passphrase set. Your recovery key still works.")
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def rotate_recovery_key(self):
        password = self._password("Confirm current passphrase")
        if password is None:
            return
        answer = QMessageBox.question(
            self, "Generate new recovery key",
            "Generate a new recovery key? The old key will stop working for the current vault state. Save the new key outside the USB drive.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            recovery = self._open_vault().regenerate_recovery(password)
            self._show_recovery_key("Save your new recovery key",
                                    "Save this recovery key outside the USB drive. It will not be shown again:",
                                    recovery)
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def register_trusted_host(self):
        try:
            location = self.root.resolve(strict=True)
            if not location.drive or removable_volume_guid(location.drive[0]) is None:
                raise ContainerError("Trusted laptop registration requires a removable USB vault")
        except (ContainerError, OSError) as exc:
            self._error(exc)
            return
        password = self._password("Confirm current passphrase")
        if password is None:
            return
        recovery = self._recovery_key()
        if recovery is None:
            return
        try:
            self._open_vault().register_host(password, recovery)
            HostBindingStore().save(binding_for(self.vault))
            self._refresh()
            QMessageBox.information(self, "Safe Vault", "This laptop is registered. Reconnect the USB vault while Safe Vault is open to test automatic unlock.")
        except (ContainerError, OSError) as exc:
            self._refresh()
            self._error(exc)

    def revoke_trusted_host(self):
        password = self._password("Confirm current passphrase")
        if password is None:
            return
        recovery = self._recovery_key()
        if recovery is None:
            return
        try:
            revoked = self._open_vault().revoke_host(password, recovery)
            self._refresh()
            QMessageBox.information(self, "Safe Vault", "Trusted laptop revoked; encrypted files are preserved." if revoked else "Credentials verified; no trusted laptop is registered.")
        except (ContainerError, OSError) as exc:
            self._refresh()
            self._error(exc)

    def setup_selected_usb(self):
        drive = self.selected_usb
        if drive is None:
            return
        current = inspect_drive(drive.drive)
        if current.vaults or not current.can_create:
            self._refresh_usb()
            self._error(ContainerError("This USB is no longer ready for first-time setup"))
            return
        name = self.signup_name.text().strip()
        vault_name = self.signup_vault_name.text().strip()
        password = self.signup_password.text()
        confirmation = self.signup_confirm.text()
        if not name or not vault_name or len(name) > 80 or len(vault_name) > 80:
            self._error(ContainerError("Enter a vault name and your full name (up to 80 characters each)"))
            return
        if password != confirmation:
            self._error(ContainerError("Passphrases do not match"))
            return
        try:
            if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
                raise ContainerError(f"Use a passphrase of {MIN_PASSWORD}–{MAX_PASSWORD} characters")
            check_new_password(password)
        except ContainerError as exc:
            self._error(exc)
            return
        target = current.drive / "SafeVault"
        answer = QMessageBox.question(
            self, "Set up Safe Vault",
            f"Create an encrypted vault in {target}? Existing USB files will not be formatted or changed.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        vault = None
        try:
            vault, recovery = Container.create(target, password)
            self.vault, self.root, self.guard = vault, target, vault.guard
            self.signup_password.clear()
            self.signup_confirm.clear()
            self._show_recovery_key("Save your recovery key",
                                    "Save this recovery key outside the USB drive. "
                                    "You will need it if you forget your passphrase:", recovery)
            if self.vault is not vault:
                return  # The drive was removed while the key was on screen.
            try:
                vault.set_profile(name, vault_name, self.signup_email.text(),
                                  self.signup_phone.text(), self.signup_organization.text(),
                                  base64.b64encode(self.signup_photo).decode("ascii"))
            except (ContainerError, OSError) as exc:
                QMessageBox.warning(self, "Safe Vault", f"Vault created, but your name could not be saved: {exc}")
            if self.signup_trust.isChecked():
                try:
                    vault.register_host(password, recovery)
                    HostBindingStore().save(binding_for(vault))
                except (ContainerError, OSError) as exc:
                    QMessageBox.warning(self, "Safe Vault", f"Vault created, but automatic unlock setup was incomplete: {exc}. You can retry from Settings.")
            self._show_open()
        except (ContainerError, OSError) as exc:
            if vault is not None and self.vault is None:
                vault.close()
            self._error(exc)
            self._refresh_usb()

    def unlock_selected_usb(self):
        drive = self.selected_usb
        if drive is None or len(drive.vaults) != 1:
            self._refresh_usb()
            return
        credential = self.login_password.text()
        self.login_password.clear()
        if not credential:
            self._show_login_error("Enter your recovery key" if self.login_recovery_mode.isChecked()
                                   else "Enter your passphrase")
            return
        try:
            with self._busy():
                vault = (Container.unlock(drive.vaults[0], recovery=credential)
                         if self.login_recovery_mode.isChecked() else
                         Container.unlock(drive.vaults[0], password=credential))
            self.vault, self.root, self.guard = vault, vault.root, vault.guard
            self.opened_with_recovery = self.login_recovery_mode.isChecked()
            self._show_open()
        except (ContainerError, OSError) as exc:
            self._show_login_error(str(exc))
            return
        if self.opened_with_recovery:
            answer = QMessageBox.question(
                self, "Forgot your passphrase?",
                "You unlocked with your recovery key. Set a new passphrase now?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
            if answer == QMessageBox.StandardButton.Yes:
                self._set_new_passphrase(credential)

    def unlock_trusted_usb(self):
        drive = self.selected_usb
        service_pid = running_service_pid()
        if drive is None or len(drive.vaults) != 1 or service_pid is None or not self.service_events.available:
            self._error(ContainerError("Trusted-device unlock needs one detected vault and the running device service"))
            return
        vault = None
        try:
            matches = [(binding, path) for binding in HostBindingStore().bindings(strict=True)
                       if (path := binding.path_on_drive(drive.drive.drive[0])) == drive.vaults[0]]
            if len(matches) != 1:
                raise ContainerError("This USB is not registered to this laptop")
            binding, path = matches[0]
            if self.lock_markers.contains(binding.container_id):
                self._show_login_error("This vault was locked. Enter your passphrase or recovery key, "
                                       "or reconnect the USB drive.")
                return
            vault = Container._unlock_registered_host(path)
            if (vault.cid.hex() != binding.container_id or
                    vault.header["host"]["registration_id"] != binding.registration_id or
                    running_service_pid() != service_pid or not vault.guard.check()):
                raise ContainerError("Trusted-device proof could not be verified")
            self.vault, self.root, self.guard = vault, path, vault.guard
            self.auto_unlocked = True
            self.auto_service_pid = service_pid
            self._show_open()
        except (ContainerError, OSError, KeyError) as exc:
            if vault is not None and self.vault is None:
                vault.close()
            self._error(exc)

    def open_container(self):
        drive = self.selected_usb
        if drive is None:
            self._error(ContainerError("Connect and select a USB drive first"))
            return
        root = QFileDialog.getExistingDirectory(self, "Choose a vault folder on this USB", str(drive.drive))
        if not root:
            return
        try:
            if not Path(root).resolve(strict=True).is_relative_to(drive.drive.resolve(strict=True)):
                raise ContainerError("Choose a vault folder on the selected USB drive")
        except (ContainerError, OSError) as exc:
            self._error(exc)
            return
        if not (Path(root) / "header.json").is_file():
            self._error(ContainerError("That folder is not a Safe Vault. Choose the folder that contains header.json."))
            return
        # The ordinary unlock page then offers every credential, including recovery.
        self._chosen_vault = (drive.drive, Path(root))
        self._refresh_usb()

    def _selected_file(self) -> str | None:
        item = self.files.currentItem()
        if item is None or item.text().endswith("/"):
            self._error(ContainerError("Select a file"))
            return None
        return item.text()

    def import_file(self):
        sources, _ = QFileDialog.getOpenFileNames(self, "Choose one or more files to import")
        if len(sources) > 1:
            self._import_several(sources)
            return
        for source in sources:
            name, ok = QInputDialog.getText(self, "Import file", "Name in the vault (use folder/name to place it in a folder):", text=Path(source).name)
            if ok:
                try:
                    vault = self._open_vault()
                    self._run(f"Importing {Path(source).name}",
                              lambda progress: vault.import_file(source, name, progress), vault)
                    self._refresh()
                except (ContainerError, OSError) as exc:
                    self._error(exc)

    def _import_several(self, sources: list[str]):
        top = "(top level)"
        try:
            choices = [top, *sorted(self._open_vault().list_folders())]
        except (ContainerError, OSError) as exc:
            self._error(exc)
            return
        folder = top
        if len(choices) > 1:
            folder, ok = QInputDialog.getItem(self, "Import files", f"Put {len(sources)} files in:", choices, 0, False)
            if not ok:
                return
        prefix = "" if folder == top else folder + "/"
        self._import_many([(Path(source), prefix + Path(source).name) for source in sources], [], [],
                          folder if prefix else "the top level of the vault")

    def import_folder(self):
        source = QFileDialog.getExistingDirectory(self, "Choose a folder to import")
        if not source:
            return
        try:
            vault = self._open_vault()
            plan = self._run("Looking through the folder",
                             lambda progress: plan_folder(source, vault.root, progress), vault)
        except (ContainerError, OSError) as exc:
            self._error(exc)
            return
        if not plan.folders:
            self._error(ContainerError(f"This folder cannot be imported: {plan.skipped[0][1]}"))
            return
        self._import_many(plan.files, plan.folders, plan.skipped, plan.folders[0])

    def _import_many(self, files: list[tuple[Path, str]], folders: list[str],
                     skipped: list[tuple[str, str]], where: str):
        count = "1 file" if len(files) == 1 else f"{len(files)} files"
        try:
            vault = self._open_vault()
            size = 0
            for path, _name in files:
                try:
                    size += path.stat().st_size
                except OSError:
                    pass  # The import itself reports files it cannot read.
            free = shutil.disk_usage(vault.root).free
            if size > free:
                raise ContainerError(f"Not enough space: these files need {format_size(size)}, "
                                     f"but the drive has {format_size(free)} free")
            existing = len(set(vault.list_files()).intersection(name for _path, name in files))
            question = f"Import {count} ({format_size(size)}) into {where}?"
            if existing:
                question += (f"\n\n{existing} already in the vault will be saved as new versions. "
                             "The earlier versions are kept.")
            if QMessageBox.question(self, "Import files", question,
                                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                                    ) != QMessageBox.StandardButton.Yes:
                return
            vault = self._open_vault()
            failed = self._run(f"Importing {count}",
                               lambda progress: vault.import_files(files, folders, progress), vault)
            self._refresh()
        except (ContainerError, OSError) as exc:
            self._error(exc)
            return
        names = {name for _path, name in files}
        done = len(files) - sum(name in names for name, _reason in failed)
        message = f"Imported {done} of {count}." if done != len(files) else f"Imported {count}."
        missed = [*skipped, *failed]
        if not missed:
            QMessageBox.information(self, "Safe Vault", message)
            return
        lines = [f"{name}: {reason}" for name, reason in missed[:8]]
        if len(missed) > 8:
            lines.append(f"…and {len(missed) - 8} more")
        QMessageBox.warning(self, "Safe Vault", message + "\n\nLeft out:\n" + "\n".join(lines))

    def export_file(self):
        name = self._selected_file()
        if name is None:
            return
        destination, _ = QFileDialog.getSaveFileName(self, "Export file", Path(name).name)
        if not destination:
            return
        by_recovery = self.opened_with_recovery
        credential = (self._recovery_key() if by_recovery else
                      self._password("Confirm export with your current passphrase"))
        if credential is None:
            return
        try:
            vault = self._open_vault()

            def work(progress):
                checked = (Container.unlock(vault.root, recovery=credential) if by_recovery else
                           Container.unlock(vault.root, password=credential))
                try:
                    if not hmac.compare_digest(checked.mek, vault.mek):
                        raise ContainerError("This credential does not match the open vault")
                finally:
                    checked.close()
                vault.read_file(name, destination, progress)

            self._run(f"Exporting {Path(name).name}", work, vault)
            QMessageBox.information(self, "Safe Vault", "Export completed")
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def new_folder(self):
        name, ok = QInputDialog.getText(self, "New folder", "Folder path:")
        if ok:
            try:
                self._open_vault().create_folder(name)
                self._refresh()
            except (ContainerError, OSError) as exc:
                self._error(exc)

    def rename_file(self):
        name = self._selected_file()
        if name is None:
            return
        new_name, ok = QInputDialog.getText(self, "Rename file", "New vault path:", text=name)
        if ok and new_name != name:
            try:
                self._open_vault().rename_file(name, new_name)
                self._refresh()
            except (ContainerError, OSError) as exc:
                self._error(exc)

    def trash_file(self):
        name = self._selected_file()
        if name is None:
            return
        try:
            self._open_vault().move_to_trash(name)
            self._refresh()
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def restore_trash_file(self):
        item = self.trash_items.currentItem()
        item_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not item_id:
            self._error(ContainerError("Select a file in Recycle Bin"))
            return
        try:
            self._open_vault().restore_from_trash(item_id)
            self._refresh()
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def delete_trash_file(self):
        item = self.trash_items.currentItem()
        if item is not None:
            self._delete_permanently([item.data(Qt.ItemDataRole.UserRole)], f'"{item.text()}"')

    def empty_trash(self):
        items = [self.trash_items.item(row).data(Qt.ItemDataRole.UserRole)
                 for row in range(self.trash_items.count())]
        if items:
            self._delete_permanently(items, "1 file" if len(items) == 1 else f"all {len(items)} files")

    def _delete_permanently(self, item_ids: list[str], what: str):
        answer = QMessageBox.question(
            self, "Delete permanently",
            f"Permanently delete {what} from the Recycle Bin, including saved versions? This cannot be undone. "
            "Backups made earlier still contain the files.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            vault = self._open_vault()
            with self._busy():
                freed = vault.delete_from_trash(*item_ids)
            self._refresh()
            QMessageBox.information(self, "Safe Vault", f"Permanently deleted. {format_size(freed)} freed on the drive.")
        except (ContainerError, OSError) as exc:
            if self.vault is not None and not self.vault.closed:
                self._refresh()
            self._error(exc)

    def restore_selected_version(self):
        item = self.version_items.currentItem()
        selected = item.data(Qt.ItemDataRole.UserRole) if item else None
        if selected is None:
            self._error(ContainerError("Select a saved version"))
            return
        name, index = selected
        answer = QMessageBox.question(
            self, "Restore saved version", f"Restore saved version {index + 1} of {name}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self._open_vault().restore_version(name, index)
            self._refresh()
            QMessageBox.information(self, "Safe Vault", f"Restored {name}. The previous current version remains saved.")
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def backup(self):
        destination = QFileDialog.getExistingDirectory(self, "Choose a backup destination parent")
        if destination:
            try:
                vault = self._open_vault()
                path = Path(destination) / (vault.root.name + ".backup")
                if path.exists():
                    path = path.with_name(path.name + datetime.now().strftime("-%Y%m%d-%H%M%S"))
                self._run("Creating a verified backup",
                          lambda progress: vault.create_backup(path, progress), vault)
                self._last_backup_status = "Today, " + datetime.now().strftime("%I:%M %p").lstrip("0")
                self._refresh()
                QMessageBox.information(self, "Safe Vault", f"Verified backup created at {path}")
            except (ContainerError, OSError) as exc:
                self._error(exc)

    def verify_vault(self):
        try:
            vault = self._open_vault()
            self._run("Checking every stored file", vault.verify, vault)
            if vault.index_damaged:
                QMessageBox.warning(self, "Safe Vault", self.INDEX_WARNING)
                return
            QMessageBox.information(self, "Safe Vault", "All current, saved, and recycled file data verified.")
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def restore_backup(self):
        backup = QFileDialog.getExistingDirectory(self, "Choose an encrypted backup folder")
        if not backup:
            return
        parent = QFileDialog.getExistingDirectory(self, "Choose a destination parent for the restored vault")
        if not parent:
            return
        destination = Path(parent) / (Path(backup).name + ".restored")
        if destination.exists():
            self._error(ContainerError(f"Restore folder already exists: {destination}"))
            return
        password = self._password("Backup passphrase")
        if password is None:
            return
        recovery = self._recovery_key()
        if recovery is None:
            return
        try:
            self._run("Restoring the backup", lambda progress: Container.restore_backup(
                backup, destination, password, recovery, progress), None)
            QMessageBox.information(self, "Safe Vault", f"Verified backup restored to {destination}")
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def lock(self):
        self.timer.stop()
        self.device_timer.stop()
        if self.vault is not None:
            # A vault closed by drive removal has no header left, so it is not marked
            # and automatic unlock still works when the drive returns.
            if not self.vault.closed and isinstance(self.vault.header.get("host"), dict):
                self.lock_markers.add(self.vault.cid.hex())
            self.vault.close()
        self.vault = None
        self.root = None
        self.guard = None
        self.opened_with_recovery = False
        self.auto_unlocked = False
        self.auto_service_pid = None
        self._last_backup_status = None
        self._show_locked()

    def closeEvent(self, event):
        if self._job is not None:
            # Stop cleanly first; a thread must not outlive the window.
            self._job.cancel()
            event.ignore()
            return
        self.timer.stop()
        self.device_timer.stop()
        self.usb_timer.stop()
        if self.vault is not None:
            self.vault.close()
            self.vault = None
        self.service_events.close()
        app = QApplication.instance()
        if app is not None:
            app.removeNativeEventFilter(self.volume_filter)
            app.removeEventFilter(self)
        super().closeEvent(event)


def main() -> int:
    if sys.platform == "win32":
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SafeVault.Prototype")
    app = QApplication(sys.argv)
    icon_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
    icon = QIcon(str(icon_root / "assets" / "safe_vault.ico"))
    app.setWindowIcon(icon)
    window = VaultWindow()
    window.setWindowIcon(icon)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

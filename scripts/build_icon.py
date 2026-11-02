"""Generate the Safe Vault Windows icon from a scalable Qt drawing."""

from __future__ import annotations

import struct
from pathlib import Path

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QImage, QLinearGradient, QPainter, QPainterPath, QPen


def render(size: int) -> QImage:
    image = QImage(size, size, QImage.Format.Format_ARGB32)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.scale(size / 256, size / 256)

    tile = QPainterPath()
    tile.addRoundedRect(QRectF(12, 12, 232, 232), 54, 54)
    gradient = QLinearGradient(20, 12, 224, 244)
    gradient.setColorAt(0, QColor("#39a8ff"))
    gradient.setColorAt(0.55, QColor("#217ee9"))
    gradient.setColorAt(1, QColor("#1248bb"))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(gradient)
    painter.drawPath(tile)

    shield = QPainterPath()
    shield.moveTo(128, 48)
    shield.cubicTo(157, 64, 181, 69, 197, 73)
    shield.lineTo(197, 125)
    shield.cubicTo(197, 165, 169, 193, 128, 215)
    shield.cubicTo(87, 193, 59, 165, 59, 125)
    shield.lineTo(59, 73)
    shield.cubicTo(75, 69, 99, 64, 128, 48)
    shield.closeSubpath()
    painter.setBrush(QColor("#153872"))
    painter.setPen(QPen(QColor("#f8fcff"), 13, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    painter.drawPath(shield)
    painter.setPen(QPen(QColor("#f8fcff"), 17, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    painter.drawPolyline([QPointF(91, 130), QPointF(117, 155), QPointF(165, 105)])
    painter.end()
    return image


def png_bytes(image: QImage) -> bytes:
    output = QByteArray()
    buffer = QBuffer(output)
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    if not image.save(buffer, "PNG"):
        raise RuntimeError("Could not encode Safe Vault icon")
    buffer.close()
    return bytes(output)


def main() -> None:
    root = Path(__file__).resolve().parents[1] / "assets"
    root.mkdir(exist_ok=True)
    render(512).save(str(root / "safe_vault.png"), "PNG")
    sizes = (16, 24, 32, 48, 64, 128, 256)
    images = [png_bytes(render(size)) for size in sizes]
    offset = 6 + 16 * len(images)
    entries = []
    for size, data in zip(sizes, images):
        entries.append(struct.pack("<BBBBHHII", 0 if size == 256 else size,
                                   0 if size == 256 else size, 0, 0, 1, 32,
                                   len(data), offset))
        offset += len(data)
    (root / "safe_vault.ico").write_bytes(
        struct.pack("<HHH", 0, 1, len(images)) + b"".join(entries) + b"".join(images))


if __name__ == "__main__":
    main()

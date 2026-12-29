#include "gui/archive_map_widget.hpp"

#include <algorithm>

#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QToolTip>

#include "gui/theme.hpp"

namespace tajimari::gui {

ArchiveMapWidget::ArchiveMapWidget(QWidget* parent) : QWidget(parent) {
    setMouseTracking(true);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
}

void ArchiveMapWidget::set_archive(const tajimari::pack::Footer& footer,
                                   uint64_t total_file_size) {
    segments_.clear();
    total_size_ = total_file_size;

    if (footer.payload_offset > 0) {
        segments_.push_back({QStringLiteral("Shell"), 0, footer.payload_offset, QColor("#565E6B")});
    }
    if (footer.payload_size > 0) {
        segments_.push_back({QStringLiteral("Payload"), footer.payload_offset,
                             footer.payload_size, QColor("#2F80ED")});
    }
    if (footer.vm_size > 0) {
        segments_.push_back({QStringLiteral("VM Guard"), footer.vm_offset,
                             footer.vm_size, QColor("#D97706")});
    }
    if (footer.target_vm_size > 0) {
        segments_.push_back({QStringLiteral("Target VM"), footer.target_vm_offset,
                             footer.target_vm_size, QColor("#7C3AED")});
    }
    const uint64_t footer_offset =
        total_file_size >= tajimari::pack::FOOTER_SIZE
            ? total_file_size - tajimari::pack::FOOTER_SIZE
            : 0;
    segments_.push_back({QStringLiteral("Footer"), footer_offset,
                         tajimari::pack::FOOTER_SIZE, QColor("#16A34A")});

    std::sort(segments_.begin(), segments_.end(),
              [](const Segment& a, const Segment& b) { return a.offset < b.offset; });
    update();
}

void ArchiveMapWidget::clear() {
    segments_.clear();
    drawn_rects_.clear();
    total_size_ = 0;
    update();
}

QSize ArchiveMapWidget::sizeHint() const {
    return QSize(480, 42);
}

QSize ArchiveMapWidget::minimumSizeHint() const {
    return QSize(260, 40);
}

void ArchiveMapWidget::paintEvent(QPaintEvent* event) {
    Q_UNUSED(event);
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing, true);

    drawn_rects_.clear();

    const QRectF bar_rect(0, 2, width(), 16);
    QPainterPath clip_path;
    clip_path.addRoundedRect(bar_rect, 3, 3);

    if (segments_.empty() || total_size_ == 0) {
        painter.fillPath(clip_path, QColor(128, 128, 128, 35));
        return;
    }

    const qreal min_w = 10.0;
    const qreal gap = 1.5;
    const qreal available =
        std::max<qreal>(1.0, bar_rect.width() - gap * (segments_.size() - 1));

    std::vector<qreal> widths(segments_.size(), 0.0);
    qreal total_bytes = 0.0;
    for (const Segment& s : segments_) {
        total_bytes += static_cast<qreal>(s.size);
    }
    if (total_bytes <= 0.0) {
        total_bytes = 1.0;
    }

    qreal fixed_sum = 0.0;
    qreal flexible_bytes = 0.0;
    for (size_t i = 0; i < segments_.size(); ++i) {
        const qreal raw = available * (static_cast<qreal>(segments_[i].size) / total_bytes);
        if (raw < min_w) {
            widths[i] = min_w;
            fixed_sum += min_w;
        } else {
            flexible_bytes += static_cast<qreal>(segments_[i].size);
        }
    }
    const qreal remaining = std::max<qreal>(0.0, available - fixed_sum);
    for (size_t i = 0; i < segments_.size(); ++i) {
        if (widths[i] == 0.0) {
            widths[i] = flexible_bytes > 0.0
                ? remaining * (static_cast<qreal>(segments_[i].size) / flexible_bytes)
                : (remaining / static_cast<qreal>(segments_.size()));
        }
    }

    painter.save();
    painter.setClipPath(clip_path);
    qreal x = bar_rect.left();
    for (size_t i = 0; i < segments_.size(); ++i) {
        const qreal w = (i + 1 == segments_.size())
            ? std::max<qreal>(2.0, bar_rect.right() - x)
            : widths[i];
        const QRectF r(x, bar_rect.top(), w, bar_rect.height());
        painter.fillRect(r, segments_[i].color);
        drawn_rects_.push_back({r, segments_[i]});

        if (w >= 64.0) {
            const QColor& c = segments_[i].color;
            const double lum = 0.299 * c.red() + 0.587 * c.green() + 0.114 * c.blue();
            painter.setPen(lum < 150.0 ? QColor("#F3F4F6") : QColor("#111827"));
            QFont f = painter.font();
            f.setPointSize(9);
            f.setBold(true);
            painter.setFont(f);
            painter.drawText(r.adjusted(4, 0, -4, 0), Qt::AlignCenter,
                             format_bytes(segments_[i].size));
        }
        x += w + gap;
    }
    painter.restore();

    // Compact single-line legend
    QFont legend_font = painter.font();
    legend_font.setPointSize(10);
    painter.setFont(legend_font);
    const QFontMetrics fm(legend_font);

    qreal lx = 0.0;
    const qreal ly = bar_rect.bottom() + 14.0;
    const QColor text_color = palette().color(QPalette::WindowText);
    for (const Segment& seg : segments_) {
        const QString text =
            QStringLiteral("%1 %2").arg(seg.label, format_bytes(seg.size));
        const qreal item_w = 12.0 + fm.horizontalAdvance(text) + 14.0;
        if (lx + item_w > width() && lx > 0.0) {
            break;
        }
        painter.setPen(Qt::NoPen);
        painter.setBrush(seg.color);
        painter.drawRoundedRect(QRectF(lx, ly - 8.0, 8.0, 8.0), 2.0, 2.0);
        painter.setPen(text_color);
        painter.drawText(QPointF(lx + 12.0, ly), text);
        lx += item_w;
    }
}

void ArchiveMapWidget::mouseMoveEvent(QMouseEvent* event) {
    const QPointF pos = event->position();
    for (const DrawnRect& dr : drawn_rects_) {
        if (dr.rect.contains(pos)) {
            const double pct =
                total_size_ > 0
                    ? (100.0 * static_cast<double>(dr.segment.size) /
                       static_cast<double>(total_size_))
                    : 0.0;
            QToolTip::showText(
                event->globalPosition().toPoint(),
                QStringLiteral("%1\n偏移: 0x%2 (%3)\n大小: %4 (%5%)")
                    .arg(dr.segment.label)
                    .arg(QString::number(dr.segment.offset, 16))
                    .arg(dr.segment.offset)
                    .arg(format_bytes_detailed(dr.segment.size))
                    .arg(QString::number(pct, 'f', 1)),
                this);
            return;
        }
    }
    QToolTip::hideText();
}

}  // namespace tajimari::gui

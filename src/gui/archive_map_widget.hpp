#pragma once

#include <cstdint>
#include <vector>

#include <QColor>
#include <QString>
#include <QWidget>

#include "tajimari/archive.hpp"

namespace tajimari::gui {

// Visual proportional bar displaying the regions of a protected Tajimari
// container: Shell | Encrypted Payload | VM Guard | Target VM | Footer v3.
class ArchiveMapWidget : public QWidget {
    Q_OBJECT

public:
    struct Segment {
        QString label;
        uint64_t offset = 0;
        uint64_t size = 0;
        QColor color;
    };

    explicit ArchiveMapWidget(QWidget* parent = nullptr);

    void set_archive(const tajimari::pack::Footer& footer, uint64_t total_file_size);
    void clear();

    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;

protected:
    void paintEvent(QPaintEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;

private:
    struct DrawnRect {
        QRectF rect;
        Segment segment;
    };

    std::vector<Segment> segments_;
    std::vector<DrawnRect> drawn_rects_;
    uint64_t total_size_ = 0;
};

}  // namespace tajimari::gui

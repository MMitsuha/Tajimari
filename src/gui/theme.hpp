#pragma once

#include <cstdint>

#include <QFont>
#include <QIcon>
#include <QPixmap>
#include <QProxyStyle>
#include <QString>

#include "tajimari/vm.hpp"

namespace tajimari::gui {

enum class ThemeMode {
    Dark,
    Light,
};

// Fusion proxy style that draws crisp vector checkmarks and radio dots
// matching the active Dark/Light theme.
class TajimariStyle : public QProxyStyle {
public:
    explicit TajimariStyle(ThemeMode mode = ThemeMode::Dark);
    static void set_active_theme(ThemeMode mode);

    void drawPrimitive(PrimitiveElement element, const QStyleOption* option,
                       QPainter* painter, const QWidget* widget = nullptr) const override;
};

QString stylesheet_for(ThemeMode mode);
QPixmap render_app_icon(int logical_size, qreal dpr = 2.0);
QIcon create_app_icon();
QFont mono_font(int point_size = 10);

QString format_bytes(uint64_t bytes);
QString format_bytes_detailed(uint64_t bytes);
QString find_default_shell_executable();
void reveal_in_file_manager(const QString& file_path);
QString shell_quote_arg(const QString& arg);
QString format_vm_operands(const tajimari::vm::Instruction& inst);

}  // namespace tajimari::gui

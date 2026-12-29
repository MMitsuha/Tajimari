#include "gui/theme.hpp"

#include <cmath>
#include <utility>

#include <QCoreApplication>
#include <QDesktopServices>
#include <QDir>
#include <QFileInfo>
#include <QFontInfo>
#include <QPainter>
#include <QPainterPath>
#include <QPolygonF>
#include <QProcess>
#include <QStandardPaths>
#include <QStyleFactory>
#include <QStyleOption>
#include <QUrl>

#include "tajimari/base.hpp"

namespace tajimari::gui {

namespace {

ThemeMode g_active_style_theme = ThemeMode::Dark;

struct Palette {
    const char* bg_window;
    const char* bg_sidebar;
    const char* bg_surface;
    const char* bg_input;
    const char* bg_button;
    const char* bg_hover;
    const char* bg_selected;
    const char* border;
    const char* border_strong;
    const char* text_primary;
    const char* text_secondary;
    const char* text_muted;
    const char* accent;
    const char* accent_hover;
    const char* accent_pressed;
    const char* accent_fg;
    const char* nav_checked_bg;
    const char* status_ok;
    const char* status_warn;
    const char* status_err;
    const char* scrollbar;
};

constexpr Palette kDarkPalette = {
    "#1C1D20",  // bg_window
    "#222428",  // bg_sidebar
    "#212327",  // bg_surface
    "#17181B",  // bg_input
    "#2A2D33",  // bg_button
    "#32363E",  // bg_hover
    "#243B5C",  // bg_selected
    "#30343B",  // border
    "#424751",  // border_strong
    "#E6E8EC",  // text_primary
    "#B8BFC9",  // text_secondary
    "#858D99",  // text_muted
    "#2F80ED",  // accent
    "#3E8CF2",  // accent_hover
    "#246BCE",  // accent_pressed
    "#FFFFFF",  // accent_fg
    "#2A3240",  // nav_checked_bg
    "#4ADE80",  // status_ok
    "#FBBF24",  // status_warn
    "#F87171",  // status_err
    "#454B55",  // scrollbar
};

constexpr Palette kLightPalette = {
    "#F3F4F6",  // bg_window
    "#EAECEF",  // bg_sidebar
    "#FFFFFF",  // bg_surface
    "#FFFFFF",  // bg_input
    "#FFFFFF",  // bg_button
    "#EDF0F4",  // bg_hover
    "#DCEAFE",  // bg_selected
    "#D6DAE0",  // border
    "#BFC5CF",  // border_strong
    "#181B20",  // text_primary
    "#3F4652",  // text_secondary
    "#68707D",  // text_muted
    "#1A6FD4",  // accent
    "#1562BE",  // accent_hover
    "#1253A1",  // accent_pressed
    "#FFFFFF",  // accent_fg
    "#DCE6F4",  // nav_checked_bg
    "#15803D",  // status_ok
    "#B45309",  // status_warn
    "#C81E1E",  // status_err
    "#C4CAD4",  // scrollbar
};

bool is_branch_target_kind(tajimari::vm::Kind kind) {
    using tajimari::vm::Kind;
    switch (kind) {
        case Kind::Jmp:
        case Kind::Je:
        case Kind::Jne:
        case Kind::Jlt:
        case Kind::Jgt:
        case Kind::Jle:
        case Kind::Jge:
        case Kind::JSlt:
        case Kind::JSle:
        case Kind::JSgt:
        case Kind::JSge:
        case Kind::Call:
        case Kind::Jcs:
        case Kind::Jcc:
        case Kind::Jhi:
        case Kind::Jls:
        case Kind::Jmi:
        case Kind::Jpl:
        case Kind::Jvs:
        case Kind::Jvc:
            return true;
        default:
            return false;
    }
}

}  // namespace

TajimariStyle::TajimariStyle(ThemeMode mode)
    : QProxyStyle(QStyleFactory::create(QStringLiteral("Fusion"))) {
    g_active_style_theme = mode;
}

void TajimariStyle::set_active_theme(ThemeMode mode) {
    g_active_style_theme = mode;
}

void TajimariStyle::drawPrimitive(PrimitiveElement element,
                                  const QStyleOption* option,
                                  QPainter* painter,
                                  const QWidget* widget) const {
    if (element == PE_IndicatorCheckBox || element == PE_IndicatorRadioButton) {
        const Palette& p = (g_active_style_theme == ThemeMode::Dark) ? kDarkPalette : kLightPalette;
        const bool checked = (option->state & State_On) != 0;
        const bool hovered = (option->state & State_MouseOver) != 0;
        const bool enabled = (option->state & State_Enabled) != 0;

        painter->save();
        painter->setRenderHint(QPainter::Antialiasing, true);

        const qreal box_size = 13.5;
        const QPointF center = QRectF(option->rect).center();
        const QRectF r(center.x() - box_size / 2.0,
                       center.y() - box_size / 2.0,
                       box_size, box_size);

        QColor accent(p.accent);
        QColor border(hovered ? p.accent : p.border_strong);
        QColor bg(p.bg_input);
        QColor fg(p.accent_fg);
        if (!enabled) {
            accent.setAlpha(110);
            border.setAlpha(110);
            fg.setAlpha(150);
        }

        if (element == PE_IndicatorCheckBox) {
            if (checked) {
                painter->setPen(QPen(accent, 1.0));
                painter->setBrush(accent);
                painter->drawRoundedRect(r, 3.0, 3.0);

                QPainterPath tick;
                tick.moveTo(r.left() + 3.0, r.top() + 7.0);
                tick.lineTo(r.left() + 5.6, r.top() + 9.7);
                tick.lineTo(r.left() + 10.5, r.top() + 4.1);
                painter->setBrush(Qt::NoBrush);
                painter->setPen(QPen(fg, 1.8, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
                painter->drawPath(tick);
            } else {
                painter->setPen(QPen(border, 1.2));
                painter->setBrush(bg);
                painter->drawRoundedRect(r, 3.0, 3.0);
            }
        } else {
            if (checked) {
                painter->setPen(QPen(accent, 1.2));
                painter->setBrush(accent);
                painter->drawEllipse(r);

                painter->setPen(Qt::NoPen);
                painter->setBrush(fg);
                painter->drawEllipse(r.center(), 2.6, 2.6);
            } else {
                painter->setPen(QPen(border, 1.2));
                painter->setBrush(bg);
                painter->drawEllipse(r);
            }
        }
        painter->restore();
        return;
    }

    QProxyStyle::drawPrimitive(element, option, painter, widget);
}

QString stylesheet_for(ThemeMode mode) {
    const Palette& p = (mode == ThemeMode::Dark) ? kDarkPalette : kLightPalette;

    QString qss = R"(
        * {
            font-family: -apple-system, "PingFang SC", "SF Pro Text", "Segoe UI", "Microsoft YaHei", sans-serif;
            font-size: 12px;
            outline: none;
        }

        QMainWindow, QDialog {
            background-color: @bg_window;
            color: @text_primary;
        }

        QWidget {
            color: @text_primary;
        }

        QFrame#sidebar {
            background-color: @bg_sidebar;
            border-right: 1px solid @border;
        }

        QGroupBox {
            background-color: @bg_surface;
            border: 1px solid @border;
            border-radius: 5px;
            margin-top: 7px;
            padding: 6px 0px 0px 0px;
            font-weight: 600;
            color: @text_secondary;
        }

        QGroupBox::title {
            subcontrol-origin: margin;
            subcontrol-position: top left;
            left: 8px;
            padding: 0 4px;
            background-color: @bg_window;
            color: @text_secondary;
        }

        QLabel {
            background: transparent;
            color: @text_primary;
        }

        QLabel[role="muted"] {
            color: @text_muted;
            font-size: 11px;
        }

        QLabel[role="brandTitle"] {
            font-size: 14px;
            font-weight: 700;
            color: @text_primary;
        }

        QLabel[state="ok"] {
            color: @status_ok;
            font-weight: 600;
        }

        QLabel[state="warn"] {
            color: @status_warn;
            font-weight: 600;
        }

        QLabel[state="err"] {
            color: @status_err;
            font-weight: 600;
        }

        QPushButton {
            background-color: @bg_button;
            color: @text_primary;
            border: 1px solid @border_strong;
            border-radius: 4px;
            padding: 4px 10px;
            min-height: 20px;
        }

        QPushButton:hover {
            background-color: @bg_hover;
            border-color: @accent;
        }

        QPushButton:pressed {
            background-color: @bg_selected;
        }

        QPushButton:disabled {
            color: @text_muted;
            border-color: @border;
        }

        QPushButton[role="primary"] {
            background-color: @accent;
            color: @accent_fg;
            border: 1px solid @accent;
            font-weight: 600;
            padding: 4px 14px;
        }

        QPushButton[role="primary"]:hover {
            background-color: @accent_hover;
            border-color: @accent_hover;
        }

        QPushButton[role="primary"]:pressed {
            background-color: @accent_pressed;
        }

        QPushButton[role="primary"]:disabled {
            background-color: @bg_button;
            border-color: @border;
            color: @text_muted;
        }

        QPushButton[role="compact"] {
            padding: 0px;
            min-width: 24px;
            min-height: 22px;
            font-weight: 600;
        }

        QPushButton[role="nav"] {
            background-color: transparent;
            color: @text_secondary;
            border: 1px solid transparent;
            border-radius: 4px;
            padding: 6px 10px;
            text-align: left;
            font-weight: 500;
        }

        QPushButton[role="nav"]:hover {
            background-color: @bg_hover;
            color: @text_primary;
        }

        QPushButton[role="nav"]:checked {
            background-color: @nav_checked_bg;
            color: @text_primary;
            border-color: @border_strong;
            font-weight: 600;
        }

        QLineEdit, QPlainTextEdit, QTextEdit, QComboBox {
            background-color: @bg_input;
            color: @text_primary;
            border: 1px solid @border_strong;
            border-radius: 4px;
            padding: 3px 7px;
            selection-background-color: @accent;
            selection-color: @accent_fg;
        }

        QLineEdit, QComboBox {
            min-height: 20px;
        }

        QSpinBox, QDateEdit {
            background-color: @bg_input;
            color: @text_primary;
            border: 1px solid @border_strong;
            border-radius: 4px;
            padding: 2px 6px;
            min-height: 22px;
            selection-background-color: @accent;
            selection-color: @accent_fg;
        }

        QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus,
        QSpinBox:focus, QDateEdit:focus, QComboBox:focus {
            border-color: @accent;
        }

        QLineEdit:read-only {
            background-color: @bg_surface;
            color: @text_secondary;
        }

        QComboBox QAbstractItemView {
            background-color: @bg_surface;
            color: @text_primary;
            border: 1px solid @border_strong;
            selection-background-color: @bg_selected;
            selection-color: @text_primary;
        }

        QCheckBox, QRadioButton {
            spacing: 6px;
            color: @text_primary;
            background: transparent;
        }

        QTabWidget::pane {
            border: 1px solid @border;
            border-radius: 4px;
            background-color: @bg_surface;
            top: -1px;
        }

        QTabBar::tab {
            background-color: transparent;
            color: @text_muted;
            border: 1px solid transparent;
            border-bottom: 2px solid transparent;
            padding: 5px 12px;
            font-weight: 500;
        }

        QTabBar::tab:hover {
            color: @text_primary;
        }

        QTabBar::tab:selected {
            color: @text_primary;
            border-bottom: 2px solid @accent;
            font-weight: 600;
        }

        QTableWidget {
            background-color: @bg_input;
            alternate-background-color: @bg_surface;
            color: @text_primary;
            border: 1px solid @border;
            border-radius: 4px;
            gridline-color: @border;
            selection-background-color: @bg_selected;
            selection-color: @text_primary;
        }

        QHeaderView::section {
            background-color: @bg_surface;
            color: @text_secondary;
            border: none;
            border-bottom: 1px solid @border_strong;
            border-right: 1px solid @border;
            padding: 3px 7px;
            font-size: 11px;
            font-weight: 600;
        }

        QProgressBar {
            background-color: @bg_input;
            border: 1px solid @border;
            border-radius: 4px;
            text-align: center;
            color: @text_primary;
            font-size: 11px;
            max-height: 16px;
        }

        QProgressBar::chunk {
            background-color: @accent;
            border-radius: 3px;
        }

        QScrollArea {
            border: none;
            background: transparent;
        }

        QScrollArea > QWidget > QWidget {
            background: transparent;
        }

        QScrollBar:vertical {
            background: transparent;
            width: 8px;
        }

        QScrollBar::handle:vertical {
            background: @scrollbar;
            border-radius: 4px;
            min-height: 24px;
        }

        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
        QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
            height: 0px;
            background: transparent;
        }

        QScrollBar:horizontal {
            background: transparent;
            height: 8px;
        }

        QScrollBar::handle:horizontal {
            background: @scrollbar;
            border-radius: 4px;
            min-width: 24px;
        }

        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
        QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
            width: 0px;
            background: transparent;
        }

        QSplitter::handle {
            background-color: transparent;
            width: 6px;
            height: 6px;
        }

        QStatusBar {
            background-color: @bg_sidebar;
            color: @text_muted;
            border-top: 1px solid @border;
            font-size: 11px;
        }

        QToolTip {
            background-color: @bg_surface;
            color: @text_primary;
            border: 1px solid @border_strong;
            border-radius: 4px;
            padding: 4px 6px;
            font-size: 11px;
        }
    )";

    const std::pair<const char*, const char*> vars[] = {
        {"@bg_window", p.bg_window},
        {"@bg_sidebar", p.bg_sidebar},
        {"@bg_surface", p.bg_surface},
        {"@bg_input", p.bg_input},
        {"@bg_button", p.bg_button},
        {"@bg_hover", p.bg_hover},
        {"@bg_selected", p.bg_selected},
        {"@border_strong", p.border_strong},
        {"@border", p.border},
        {"@text_primary", p.text_primary},
        {"@text_secondary", p.text_secondary},
        {"@text_muted", p.text_muted},
        {"@accent_hover", p.accent_hover},
        {"@accent_pressed", p.accent_pressed},
        {"@accent_fg", p.accent_fg},
        {"@accent", p.accent},
        {"@nav_checked_bg", p.nav_checked_bg},
        {"@status_ok", p.status_ok},
        {"@status_warn", p.status_warn},
        {"@status_err", p.status_err},
        {"@scrollbar", p.scrollbar},
    };
    for (const auto& [token, value] : vars) {
        qss.replace(QLatin1String(token), QLatin1String(value));
    }
    return qss;
}

QPixmap render_app_icon(int logical_size, qreal dpr) {
    const int pixel_size = static_cast<int>(std::round(logical_size * dpr));
    QPixmap pixmap(pixel_size, pixel_size);
    pixmap.setDevicePixelRatio(dpr);
    pixmap.fill(Qt::transparent);

    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing, true);

    const qreal s = logical_size;
    painter.translate(s / 2.0, s / 2.0);
    const qreal scale = s / 64.0;
    painter.scale(scale, scale);

    QPolygonF hex;
    for (int i = 0; i < 6; ++i) {
        const qreal angle = (-90.0 + 60.0 * i) * 3.14159265358979323846 / 180.0;
        hex << QPointF(26.0 * std::cos(angle), 26.0 * std::sin(angle));
    }

    painter.setBrush(QColor("#22262E"));
    painter.setPen(QPen(QColor("#2F80ED"), 3.0, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    painter.drawPolygon(hex);

    painter.setPen(Qt::NoPen);
    painter.setBrush(QColor("#E6E8EC"));
    painter.drawRoundedRect(QRectF(-11.0, -10.0, 22.0, 4.5), 1.5, 1.5);
    painter.drawRoundedRect(QRectF(-2.5, -5.5, 5.0, 17.5), 1.5, 1.5);

    return pixmap;
}

QIcon create_app_icon() {
    QIcon icon;
    for (int sz : {32, 64, 128}) {
        icon.addPixmap(render_app_icon(sz, 1.0));
    }
    return icon;
}

QFont mono_font(int point_size) {
    QFont font;
#if defined(Q_OS_MACOS)
    font.setFamily(QStringLiteral("SF Mono"));
    if (!QFontInfo(font).fixedPitch()) {
        font.setFamily(QStringLiteral("Menlo"));
    }
#elif defined(Q_OS_WIN)
    font.setFamily(QStringLiteral("Consolas"));
#else
    font.setFamily(QStringLiteral("JetBrains Mono"));
    if (!QFontInfo(font).fixedPitch()) {
        font.setFamily(QStringLiteral("Monospace"));
    }
#endif
    font.setStyleHint(QFont::Monospace);
    font.setFixedPitch(true);
    font.setPointSize(point_size);
    return font;
}

QString format_bytes(uint64_t bytes) {
    if (bytes < 1024ULL) {
        return QString::number(bytes) + QStringLiteral(" B");
    }
    if (bytes < 1024ULL * 1024ULL) {
        return QString::number(static_cast<double>(bytes) / 1024.0, 'f', 1) +
               QStringLiteral(" KiB");
    }
    if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        return QString::number(static_cast<double>(bytes) / (1024.0 * 1024.0), 'f', 2) +
               QStringLiteral(" MiB");
    }
    return QString::number(static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0), 'f', 2) +
           QStringLiteral(" GiB");
}

QString format_bytes_detailed(uint64_t bytes) {
    if (bytes < 1024ULL) {
        return QString::number(bytes) + QStringLiteral(" B");
    }
    return QStringLiteral("%1 (%2 B)").arg(format_bytes(bytes)).arg(bytes);
}

QString find_default_shell_executable() {
    const QString app_dir = QCoreApplication::applicationDirPath();
#if defined(Q_OS_WIN)
    const QStringList exe_names = {QStringLiteral("tajimari_stub.exe"),
                                   QStringLiteral("tajimari.exe")};
#else
    const QStringList exe_names = {QStringLiteral("tajimari_stub"),
                                   QStringLiteral("tajimari")};
#endif

    for (const QString& exe_name : exe_names) {
        const QStringList candidates = {
            QDir(app_dir).filePath(exe_name),
            QDir(app_dir).filePath(QStringLiteral("../Resources/") + exe_name),
            QDir(app_dir).filePath(QStringLiteral("../../../") + exe_name),
            QDir::current().filePath(exe_name),
        };
        for (const QString& candidate : candidates) {
            const QFileInfo fi(candidate);
            if (fi.exists() && fi.isFile() && fi.isExecutable()) {
                return fi.canonicalFilePath();
            }
        }
    }

    for (const QString& name : {QStringLiteral("tajimari_stub"), QStringLiteral("tajimari")}) {
        const QString in_path = QStandardPaths::findExecutable(name);
        if (!in_path.isEmpty()) {
            return in_path;
        }
    }
    return {};
}

void reveal_in_file_manager(const QString& file_path) {
    const QFileInfo fi(file_path);
    if (!fi.exists()) {
        return;
    }
#if defined(Q_OS_MACOS)
    QProcess::startDetached(QStringLiteral("open"),
                            {QStringLiteral("-R"), fi.absoluteFilePath()});
#elif defined(Q_OS_WIN)
    QProcess::startDetached(
        QStringLiteral("explorer.exe"),
        {QStringLiteral("/select,") + QDir::toNativeSeparators(fi.absoluteFilePath())});
#else
    QDesktopServices::openUrl(QUrl::fromLocalFile(fi.absolutePath()));
#endif
}

QString shell_quote_arg(const QString& arg) {
    if (arg.isEmpty()) {
        return QStringLiteral("''");
    }
    bool simple = true;
    for (const QChar c : arg) {
        const ushort u = c.unicode();
        if (!((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') ||
              (u >= '0' && u <= '9') || u == '/' || u == '.' ||
              u == '_' || u == '-' || u == '=' || u == ':' || u == '+')) {
            simple = false;
            break;
        }
    }
    if (simple) {
        return arg;
    }
    QString escaped = arg;
    escaped.replace(QLatin1Char('\''), QStringLiteral("'\\''"));
    return QLatin1Char('\'') + escaped + QLatin1Char('\'');
}

QString format_vm_operands(const tajimari::vm::Instruction& inst) {
    using tajimari::vm::Kind;
    if (inst.kind == Kind::PushImm || inst.kind == Kind::CallNative ||
        inst.kind == Kind::ExtOp) {
        const QString prefix =
            (inst.kind == Kind::ExtOp) ? QStringLiteral("sel=") : QStringLiteral("0x");
        if (inst.kind == Kind::ExtOp) {
            return prefix + QStringLiteral("0x") +
                   QString::fromStdString(tajimari::hex_u64(inst.immediate));
        }
        return prefix + QString::fromStdString(tajimari::hex_u64(inst.immediate));
    }
    if (inst.kind == Kind::PushReg || inst.kind == Kind::PopReg ||
        inst.kind == Kind::CallNativeReg) {
        return QStringLiteral("r%1").arg(static_cast<unsigned>(inst.registers[0]));
    }
    if (inst.kind >= Kind::Load8 && inst.kind <= Kind::Load64) {
        return QStringLiteral("r%1, [r%2 + r%3]")
            .arg(static_cast<unsigned>(inst.registers[0]))
            .arg(static_cast<unsigned>(inst.registers[1]))
            .arg(static_cast<unsigned>(inst.registers[2]));
    }
    if (inst.kind >= Kind::Store8 && inst.kind <= Kind::Store64) {
        return QStringLiteral("[r%2 + r%3], r%1")
            .arg(static_cast<unsigned>(inst.registers[0]))
            .arg(static_cast<unsigned>(inst.registers[1]))
            .arg(static_cast<unsigned>(inst.registers[2]));
    }
    if (is_branch_target_kind(inst.kind)) {
        return QStringLiteral("[%1]").arg(inst.target);
    }
    return {};
}

}  // namespace tajimari::gui

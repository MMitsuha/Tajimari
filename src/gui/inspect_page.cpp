#include "gui/inspect_page.hpp"

#include <algorithm>
#include <cctype>
#include <string>
#include <unordered_map>

#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMetaObject>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSplitter>
#include <QTabWidget>
#include <QTableWidget>
#include <QThread>
#include <QVBoxLayout>
#include <unordered_set>

#include "gui/archive_map_widget.hpp"
#include "gui/theme.hpp"
#include "tajimari/base.hpp"
#include "tajimari/license.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/project.hpp"

namespace tajimari::gui {

namespace {

void configure_dense_table(QTableWidget* table) {
    table->verticalHeader()->setVisible(false);
    table->verticalHeader()->setDefaultSectionSize(23);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setAlternatingRowColors(true);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
}

void add_kv_row(QTableWidget* table, const QString& key, const QString& value,
                bool mono_val = true) {
    const int row = table->rowCount();
    table->insertRow(row);
    table->setItem(row, 0, new QTableWidgetItem(key));
    auto* v = new QTableWidgetItem(value);
    if (mono_val) v->setFont(mono_font(10));
    table->setItem(row, 1, v);
}

QString preview_bytes(const std::vector<uint8_t>& data) {
    const size_t limit = std::min<size_t>(data.size(), 64);
    bool printable = true;
    for (size_t i = 0; i < limit; ++i) {
        const unsigned char c = data[i];
        if (!(std::isprint(c) || c == '\n' || c == '\r' || c == '\t')) {
            printable = false;
            break;
        }
    }
    if (printable && limit > 0) {
        QString s = QString::fromUtf8(reinterpret_cast<const char*>(data.data()),
                                      static_cast<qsizetype>(limit));
        s.replace(QLatin1Char('\n'), QStringLiteral("\\n"));
        s.replace(QLatin1Char('\r'), QStringLiteral("\\r"));
        if (data.size() > limit) s += QStringLiteral("...");
        return s;
    }
    const size_t hex_n = std::min<size_t>(data.size(), 24);
    QString hex = QString::fromStdString(
        tajimari::license::hex_encode(std::span<const uint8_t>(data.data(), hex_n)));
    if (data.size() > hex_n) hex += QStringLiteral("...");
    return QStringLiteral("0x") + hex;
}

QString format_date(const tajimari::license::Date& d) {
    if (!tajimari::license::date_is_set(d)) return QStringLiteral("未设置");
    return QStringLiteral("%1-%2-%3")
        .arg(d.year, 4, 10, QLatin1Char('0'))
        .arg(d.month, 2, 10, QLatin1Char('0'))
        .arg(d.day, 2, 10, QLatin1Char('0'));
}

}  // namespace

InspectPage::InspectPage(QWidget* parent) : QWidget(parent) {
    build_ui();
}

void InspectPage::build_ui() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(12, 10, 12, 10);
    root->setSpacing(8);

    // Top file bar
    auto* bar_row = new QHBoxLayout();
    bar_row->setSpacing(6);
    bar_row->addWidget(new QLabel(QStringLiteral("文件:"), this));
    path_edit_ = new QLineEdit(this);
    path_edit_->setFont(mono_font(10));
    path_edit_->setPlaceholderText(QStringLiteral("选择或拖入 PE / ELF / Mach-O 或 Tajimari 受保护文件"));
    auto* browse_btn = new QPushButton(QStringLiteral("打开..."), this);
    browse_btn->setProperty("role", "primary");
    auto* sym_btn = new QPushButton(QStringLiteral("符号..."), this);
    sym_btn->setToolTip(QStringLiteral("加载外部 .dSYM / .pdb / .map 调试符号"));
    watermark_btn_ = new QPushButton(QStringLiteral("扫描水印"), this);
    watermark_btn_->setEnabled(false);
    reload_btn_ = new QPushButton(QStringLiteral("刷新"), this);
    reload_btn_->setEnabled(false);

    bar_row->addWidget(path_edit_, 1);
    bar_row->addWidget(browse_btn);
    bar_row->addWidget(sym_btn);
    bar_row->addWidget(watermark_btn_);
    bar_row->addWidget(reload_btn_);
    root->addLayout(bar_row);

    connect(browse_btn, &QPushButton::clicked, this, &InspectPage::browse_file);
    connect(sym_btn, &QPushButton::clicked, this, &InspectPage::browse_symbols);
    connect(watermark_btn_, &QPushButton::clicked, this, &InspectPage::scan_watermark_now);
    connect(reload_btn_, &QPushButton::clicked, this, &InspectPage::reload_current);
    connect(path_edit_, &QLineEdit::returnPressed, this, [this]() {
        if (!path_edit_->text().trimmed().isEmpty()) {
            inspect_file(path_edit_->text().trimmed());
        }
    });

    // Summary group
    summary_group_ = new QGroupBox(QStringLiteral("摘要"), this);
    summary_group_->setVisible(false);
    auto* sum_lay = new QVBoxLayout(summary_group_);
    sum_lay->setContentsMargins(8, 6, 8, 6);
    sum_lay->setSpacing(4);

    summary_line1_ = new QLabel(summary_group_);
    summary_line1_->setFont(mono_font(10));
    summary_line1_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    summary_line1_->setWordWrap(true);
    sum_lay->addWidget(summary_line1_);

    summary_flags_ = new QLabel(summary_group_);
    summary_flags_->setProperty("role", "muted");
    summary_flags_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    summary_flags_->setWordWrap(true);
    summary_flags_->setVisible(false);
    sum_lay->addWidget(summary_flags_);

    archive_map_ = new ArchiveMapWidget(summary_group_);
    archive_map_->setVisible(false);
    sum_lay->addWidget(archive_map_);
    root->addWidget(summary_group_);

    // Detail tabs
    detail_tabs_ = new QTabWidget(this);

    // Tab 0: Overview
    overview_table_ = new QTableWidget(0, 2, detail_tabs_);
    overview_table_->setHorizontalHeaderLabels({QStringLiteral("属性"), QStringLiteral("值")});
    overview_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    overview_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    configure_dense_table(overview_table_);
    detail_tabs_->addTab(overview_table_, QStringLiteral("概览"));

    // Tab 1: Sections
    auto* sec_tab = new QWidget(detail_tabs_);
    auto* sec_lay = new QVBoxLayout(sec_tab);
    sec_lay->setContentsMargins(8, 8, 8, 8);
    sec_lay->setSpacing(6);
    sections_filter_ = new QLineEdit(sec_tab);
    sections_filter_->setPlaceholderText(QStringLiteral("筛选节名或权限..."));
    sections_table_ = new QTableWidget(0, 7, sec_tab);
    sections_table_->setHorizontalHeaderLabels(
        {QStringLiteral("#"), QStringLiteral("节名"), QStringLiteral("虚拟地址"),
         QStringLiteral("虚拟大小"), QStringLiteral("文件偏移"), QStringLiteral("文件大小"),
         QStringLiteral("权限")});
    sections_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    configure_dense_table(sections_table_);
    sec_lay->addWidget(sections_filter_);
    sec_lay->addWidget(sections_table_, 1);
    detail_tabs_->addTab(sec_tab, QStringLiteral("节表"));
    connect(sections_filter_, &QLineEdit::textChanged, this, &InspectPage::filter_sections);

    // Tab 2: Functions
    auto* fn_tab = new QWidget(detail_tabs_);
    auto* fn_lay = new QVBoxLayout(fn_tab);
    fn_lay->setContentsMargins(8, 8, 8, 8);
    fn_lay->setSpacing(6);
    functions_filter_ = new QLineEdit(fn_tab);
    functions_filter_->setPlaceholderText(QStringLiteral("筛选函数名、地址或保护状态..."));
    functions_table_ = new QTableWidget(0, 5, fn_tab);
    functions_table_->setHorizontalHeaderLabels(
        {QStringLiteral("函数名"), QStringLiteral("地址"), QStringLiteral("大小"),
         QStringLiteral("属性"), QStringLiteral("保护模式")});
    functions_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    functions_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    functions_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    functions_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    functions_table_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    configure_dense_table(functions_table_);
    fn_lay->addWidget(functions_filter_);

    auto* fn_split = new QSplitter(Qt::Vertical, fn_tab);
    fn_split->addWidget(functions_table_);
    fn_disasm_preview_ = new QPlainTextEdit(fn_split);
    fn_disasm_preview_->setReadOnly(true);
    fn_disasm_preview_->setFont(mono_font(10));
    fn_disasm_preview_->setPlaceholderText(QStringLiteral("点击上方函数查看前 64 字节十六进制与机器码预览"));
    fn_disasm_preview_->setMaximumHeight(130);
    fn_split->addWidget(fn_disasm_preview_);
    fn_split->setStretchFactor(0, 3);
    fn_split->setStretchFactor(1, 1);
    fn_lay->addWidget(fn_split, 1);
    detail_tabs_->addTab(fn_tab, QStringLiteral("函数表"));
    connect(functions_filter_, &QLineEdit::textChanged, this, &InspectPage::filter_functions);
    connect(functions_table_, &QTableWidget::itemSelectionChanged, this, &InspectPage::on_function_selected);

    // Tab 2: Imports
    auto* imp_tab = new QWidget(detail_tabs_);
    auto* imp_lay = new QVBoxLayout(imp_tab);
    imp_lay->setContentsMargins(8, 8, 8, 8);
    imp_lay->setSpacing(6);
    auto* imp_top = new QHBoxLayout();
    imp_top->setSpacing(8);
    imports_filter_ = new QLineEdit(imp_tab);
    imports_filter_->setPlaceholderText(QStringLiteral("筛选导入库或符号..."));
    imports_meta_lbl_ = new QLabel(imp_tab);
    imports_meta_lbl_->setProperty("role", "muted");
    imp_top->addWidget(imports_filter_, 1);
    imp_top->addWidget(imports_meta_lbl_);
    imports_table_ = new QTableWidget(0, 2, imp_tab);
    imports_table_->setHorizontalHeaderLabels({QStringLiteral("动态库"), QStringLiteral("符号 / 序号")});
    imports_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    imports_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    configure_dense_table(imports_table_);
    imp_lay->addLayout(imp_top);
    imp_lay->addWidget(imports_table_, 1);
    detail_tabs_->addTab(imp_tab, QStringLiteral("导入表"));
    connect(imports_filter_, &QLineEdit::textChanged, this, &InspectPage::filter_imports);

    // Tab 3: Exports
    auto* exp_tab = new QWidget(detail_tabs_);
    auto* exp_lay = new QVBoxLayout(exp_tab);
    exp_lay->setContentsMargins(8, 8, 8, 8);
    exp_lay->setSpacing(6);
    exports_filter_ = new QLineEdit(exp_tab);
    exports_filter_->setPlaceholderText(QStringLiteral("筛选导出符号..."));
    exports_table_ = new QTableWidget(0, 2, exp_tab);
    exports_table_->setHorizontalHeaderLabels({QStringLiteral("符号"), QStringLiteral("地址")});
    exports_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    exports_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    configure_dense_table(exports_table_);
    exp_lay->addWidget(exports_filter_);
    exp_lay->addWidget(exports_table_, 1);
    detail_tabs_->addTab(exp_tab, QStringLiteral("导出表"));
    connect(exports_filter_, &QLineEdit::textChanged, this, &InspectPage::filter_exports);

    // Tab 4: Virtual Files
    auto* vf_tab = new QWidget(detail_tabs_);
    auto* vf_lay = new QVBoxLayout(vf_tab);
    vf_lay->setContentsMargins(8, 8, 8, 8);
    vf_lay->setSpacing(6);
    auto* vf_top = new QHBoxLayout();
    vf_top->addStretch();
    export_vfile_btn_ = new QPushButton(QStringLiteral("导出选中..."), vf_tab);
    export_vfile_btn_->setEnabled(false);
    vf_top->addWidget(export_vfile_btn_);
    vfiles_table_ = new QTableWidget(0, 3, vf_tab);
    vfiles_table_->setHorizontalHeaderLabels(
        {QStringLiteral("名称"), QStringLiteral("大小"), QStringLiteral("预览")});
    vfiles_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    vfiles_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    vfiles_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    configure_dense_table(vfiles_table_);
    vf_lay->addLayout(vf_top);
    vf_lay->addWidget(vfiles_table_, 1);
    detail_tabs_->addTab(vf_tab, QStringLiteral("虚拟文件"));
    detail_tabs_->setTabEnabled(5, false);
    connect(export_vfile_btn_, &QPushButton::clicked, this, &InspectPage::export_selected_virtual_file);

    // Tab 6: Target VM
    auto* tvm_tab = new QWidget(detail_tabs_);
    auto* tvm_lay = new QVBoxLayout(tvm_tab);
    tvm_lay->setContentsMargins(8, 8, 8, 8);
    tvm_lay->setSpacing(6);
    auto* tvm_top = new QHBoxLayout();
    tvm_summary_lbl_ = new QLabel(tvm_tab);
    tvm_summary_lbl_->setProperty("role", "muted");
    tvm_disasm_btn_ = new QPushButton(QStringLiteral("在 VM 中反汇编"), tvm_tab);
    tvm_disasm_btn_->setEnabled(false);
    tvm_top->addWidget(tvm_summary_lbl_, 1);
    tvm_top->addWidget(tvm_disasm_btn_);
    tvm_table_ = new QTableWidget(0, 5, tvm_tab);
    tvm_table_->setHorizontalHeaderLabels(
        {QStringLiteral("#"), QStringLiteral("函数名"), QStringLiteral("映像偏移"),
         QStringLiteral("VM 入口 PC"), QStringLiteral("原字节大小")});
    tvm_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    tvm_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    tvm_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    tvm_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    tvm_table_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    configure_dense_table(tvm_table_);
    tvm_lay->addLayout(tvm_top);
    tvm_lay->addWidget(tvm_table_, 1);
    detail_tabs_->addTab(tvm_tab, QStringLiteral("目标 VM"));
    detail_tabs_->setTabEnabled(6, false);
    connect(tvm_disasm_btn_, &QPushButton::clicked, this, &InspectPage::open_target_vm_in_studio);

    root->addWidget(detail_tabs_, 1);
}

void InspectPage::browse_file() {
    const QString start_dir = current_path_.isEmpty()
        ? QDir::currentPath()
        : QFileInfo(current_path_).absolutePath();
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("选择二进制或受保护文件"), start_dir);
    if (!path.isEmpty()) {
        current_symbols_path_.clear();
        inspect_file(path);
    }
}

void InspectPage::browse_symbols() {
    const QString start_dir = current_path_.isEmpty()
        ? QDir::currentPath()
        : QFileInfo(current_path_).absolutePath();
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("选择外部符号文件 (.dSYM / .pdb / .map)"), start_dir);
    if (!path.isEmpty()) {
        current_symbols_path_ = path;
        if (!current_path_.isEmpty()) inspect_file(current_path_);
    }
}

void InspectPage::scan_watermark_now() {
    if (current_path_.isEmpty()) return;
    try {
        const auto bytes = tajimari::platform::read_file(current_path_.toStdString());
        const auto found = tajimari::project::scan_watermark(bytes);
        if (!found.found) {
            QMessageBox::information(this, QStringLiteral("水印扫描"),
                                     QStringLiteral("未在该文件中发现 Tajimari 水印。"));
            return;
        }
        bool printable = true;
        for (uint8_t b : found.watermark) {
            if (b < 0x20 || b > 0x7E) { printable = false; break; }
        }
        QString msg = QStringLiteral("位置: %1\n大小: %2 B\nHex: %3")
                          .arg(QString::fromStdString(found.location))
                          .arg(found.watermark.size())
                          .arg(QString::fromStdString(tajimari::license::hex_encode(found.watermark)));
        if (printable) {
            msg += QStringLiteral("\n文本: ") +
                   QString::fromUtf8(reinterpret_cast<const char*>(found.watermark.data()),
                                     static_cast<qsizetype>(found.watermark.size()));
        }
        QMessageBox::information(this, QStringLiteral("发现水印"), msg);
    } catch (const std::exception& e) {
        QMessageBox::critical(this, QStringLiteral("水印扫描失败"), QString::fromUtf8(e.what()));
    }
}

void InspectPage::reload_current() {
    if (!current_path_.isEmpty()) inspect_file(current_path_);
}

void InspectPage::inspect_file(const QString& path) {
    if (path.isEmpty()) return;
    current_path_ = path;
    path_edit_->setText(path);
    path_edit_->setCursorPosition(0);
    reload_btn_->setEnabled(true);
    watermark_btn_->setEnabled(true);
    emit status_message(QStringLiteral("正在分析: ") + QFileInfo(path).fileName());

    QPointer<InspectPage> self(this);
    const std::string std_path = path.toStdString();
    const std::string std_syms = current_symbols_path_.toStdString();
    QThread* worker = QThread::create([self, path, std_path, std_syms]() {
        try {
            const auto result = tajimari::packager::inspect_file(std_path, std_syms);
            std::vector<uint8_t> raw = tajimari::platform::read_file(std_path);
            if (result.is_protected) {
                try {
                    const auto unpacked = tajimari::pack::unpack(raw);
                    auto extracted = tajimari::runtime::extract_config(unpacked.payload);
                    raw = std::move(extracted.payload);
                } catch (...) {
                }
            }
            QMetaObject::invokeMethod(
                self,
                [self, path, result, raw = std::move(raw)]() mutable {
                    if (!self) return;
                    self->current_payload_bytes_ = std::move(raw);
                    self->render_result(path, result);
                    emit self->status_message(QStringLiteral("已分析: ") + QFileInfo(path).fileName());
                },
                Qt::QueuedConnection);
        } catch (const std::exception& error) {
            const QString msg = QString::fromUtf8(error.what());
            QMetaObject::invokeMethod(
                self,
                [self, msg]() {
                    if (!self) return;
                    emit self->status_message(QStringLiteral("分析失败: ") + msg);
                    QMessageBox::critical(self, QStringLiteral("镜像分析失败"), msg);
                },
                Qt::QueuedConnection);
        }
    });
    connect(worker, &QThread::finished, worker, &QObject::deleteLater);
    worker->start();
}

void InspectPage::render_result(const QString& path,
                                const tajimari::packager::InspectResult& result) {
    current_result_ = result;
    summary_group_->setVisible(true);

    const auto& info = result.binary_info;

    const QString kind_str =
        (result.is_protected && result.footer.has_value())
            ? QStringLiteral("Tajimari v%1 容器").arg(result.footer->version)
            : (info.is_executable ? QStringLiteral("原生可执行文件") : QStringLiteral("原生二进制"));

    QString line1 = QStringLiteral("%1   |   %2 %3 (%4)   |   Entry 0x%5   |   %6")
                        .arg(kind_str,
                             QString::fromStdString(tajimari::binary::format_name(info.format)),
                             QString::fromStdString(tajimari::binary::architecture_name(info.architecture)),
                             info.is_64 ? QStringLiteral("64-bit") : QStringLiteral("32-bit"),
                             QString::fromStdString(tajimari::hex_u64(info.entry_point)),
                             format_bytes(result.file_size));
    if (result.is_protected && result.footer.has_value()) {
        line1 += QStringLiteral("   |   FNV-1a 0x") +
                 QString::fromStdString(tajimari::hex_u64(result.footer->fnv_hash));
    }
    summary_line1_->setText(line1);

    if (result.is_protected && result.footer.has_value()) {
        summary_flags_->setText(
            QStringLiteral("保护标志: ") +
            QString::fromStdString(tajimari::packager::flags_text(result.footer->flags)));
        summary_flags_->setVisible(true);
        archive_map_->set_archive(*result.footer, result.file_size);
        archive_map_->setVisible(true);
    } else {
        summary_flags_->setVisible(false);
        archive_map_->clear();
        archive_map_->setVisible(false);
    }

    // Overview table
    overview_table_->setRowCount(0);
    add_kv_row(overview_table_, QStringLiteral("文件路径"), path);
    add_kv_row(overview_table_, QStringLiteral("磁盘大小"), format_bytes_detailed(result.file_size));

    if (result.is_protected && result.footer.has_value()) {
        const auto& f = *result.footer;
        add_kv_row(overview_table_, QStringLiteral("Footer 版本"),
                   QStringLiteral("v%1 (TJMR)").arg(f.version));
        add_kv_row(overview_table_, QStringLiteral("保护标志"),
                   QString::fromStdString(tajimari::packager::flags_text(f.flags)), false);
        add_kv_row(overview_table_, QStringLiteral("加密负载"),
                   QStringLiteral("offset=%1, encrypted=%2, original=%3")
                       .arg(f.payload_offset)
                       .arg(format_bytes_detailed(f.payload_size))
                       .arg(format_bytes_detailed(f.original_size)));
        add_kv_row(overview_table_, QStringLiteral("VM 守卫"),
                   f.vm_size > 0
                       ? QStringLiteral("offset=%1, size=%2")
                             .arg(f.vm_offset)
                             .arg(format_bytes_detailed(f.vm_size))
                       : QStringLiteral("未启用"),
                   f.vm_size > 0);
        add_kv_row(overview_table_, QStringLiteral("目标 VM"),
                   f.target_vm_size > 0
                       ? QStringLiteral("offset=%1, size=%2")
                             .arg(f.target_vm_offset)
                             .arg(format_bytes_detailed(f.target_vm_size))
                       : QStringLiteral("未启用"),
                   f.target_vm_size > 0);
        add_kv_row(overview_table_, QStringLiteral("FNV-1a"),
                   QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(f.fnv_hash)));

        if (!result.runtime_config.empty()) {
            const auto& rt = result.runtime_config;
            add_kv_row(overview_table_, QStringLiteral("构建日期"), format_date(rt.build_date));
            if (rt.has_license_public_key) {
                add_kv_row(overview_table_, QStringLiteral("许可公钥"),
                           QString::fromStdString(
                               tajimari::license::hex_encode(rt.license_public_key)));
            } else if (rt.has_license_secret) {
                add_kv_row(overview_table_, QStringLiteral("许可密钥"),
                           QStringLiteral("HMAC-SHA256 (32 B)"), false);
            }
            add_kv_row(overview_table_, QStringLiteral("字符串/资源保护范围"),
                       QStringLiteral("%1 / %2")
                           .arg(rt.string_ranges.size())
                           .arg(rt.resource_ranges.size()));
            add_kv_row(overview_table_, QStringLiteral("虚拟文件"),
                       QString::number(rt.virtual_files.size()));
            if (!rt.revoked_serial_hashes.empty()) {
                add_kv_row(overview_table_, QStringLiteral("吊销串号黑名单"),
                           QString::number(rt.revoked_serial_hashes.size()));
            }
            if (!rt.watermark.empty()) {
                add_kv_row(overview_table_, QStringLiteral("嵌入水印"),
                           QStringLiteral("%1 B (hex:%2)")
                               .arg(rt.watermark.size())
                               .arg(QString::fromStdString(
                                   tajimari::license::hex_encode(rt.watermark))));
            }
        }
    }

    add_kv_row(overview_table_, QStringLiteral("容器格式"),
               QString::fromStdString(tajimari::binary::format_name(info.format)));
    add_kv_row(overview_table_, QStringLiteral("架构"),
               QString::fromStdString(tajimari::binary::architecture_name(info.architecture)) +
                   (info.is_64 ? QStringLiteral(" (64-bit)") : QStringLiteral(" (32-bit)")));
    add_kv_row(overview_table_, QStringLiteral("入口点"),
               QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(info.entry_point)));
    if (info.main_entry_point != 0) {
        add_kv_row(overview_table_, QStringLiteral("main 入口"),
                   QStringLiteral("0x") +
                       QString::fromStdString(tajimari::hex_u64(info.main_entry_point)));
    }
    add_kv_row(overview_table_, QStringLiteral("映像基址"),
               QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(info.image_base)));
    add_kv_row(overview_table_, QStringLiteral("统计"),
               QStringLiteral("%1 节, %2 导入, %3 导出, %4 符号函数")
                   .arg(info.sections.size())
                   .arg(info.imports.size())
                   .arg(info.exports.size())
                   .arg(info.function_addresses.size()),
               false);

    // Sections
    const QFont mono = mono_font(10);
    sections_table_->setRowCount(static_cast<int>(info.sections.size()));
    for (size_t i = 0; i < info.sections.size(); ++i) {
        const auto& s = info.sections[i];
        const int r = static_cast<int>(i);
        QString perms;
        if (s.readable) perms += QLatin1Char('R');
        if (s.writable) perms += QLatin1Char('W');
        if (s.executable) perms += QLatin1Char('X');
        if (perms.isEmpty()) perms = QStringLiteral("-");

        auto set_cell = [&](int col, const QString& txt) {
            auto* item = new QTableWidgetItem(txt);
            item->setFont(mono);
            sections_table_->setItem(r, col, item);
        };
        set_cell(0, QString::number(i));
        set_cell(1, QString::fromStdString(s.name));
        set_cell(2, QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(s.address)));
        set_cell(3, format_bytes_detailed(s.size));
        set_cell(4, QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(s.file_offset)));
        set_cell(5, format_bytes_detailed(s.file_size));
        set_cell(6, perms);
    }
    sections_table_->resizeColumnsToContents();
    sections_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    detail_tabs_->setTabText(1, QStringLiteral("节表 (%1)").arg(info.sections.size()));

    // Functions table (with per-function v4 mode status: Native / Mutation / VM / Ultra / Locked)
    std::unordered_map<uint64_t, tajimari::targetvm::BundleEntry> vm_by_offset;
    std::unordered_map<uint64_t, size_t> mut_by_offset;
    std::unordered_set<uint64_t> lock_offsets;
    if (result.target_vm_bundle.has_value()) {
        const auto& b = *result.target_vm_bundle;
        for (const auto& entry : b.entries) {
            vm_by_offset.emplace(entry.image_offset, entry);
        }
        for (const auto& entry : b.instruction_map) {
            vm_by_offset.emplace(entry.image_offset, entry);
        }
        for (const auto& mf : b.mutated_functions) {
            mut_by_offset.emplace(mf.image_offset, mf.code.size());
        }
        for (const auto& lf : b.locked_functions) {
            lock_offsets.insert(lf.image_offset);
        }
    }
    functions_table_->setRowCount(static_cast<int>(result.functions.size()));
    fn_disasm_preview_->clear();
    for (size_t i = 0; i < result.functions.size(); ++i) {
        const auto& fn = result.functions[i];
        const int r = static_cast<int>(i);
        const std::string demangled = tajimari::targetvm::demangle_symbol(fn.name);
        auto* n_item = new QTableWidgetItem(QString::fromStdString(demangled));
        n_item->setFont(mono);
        n_item->setToolTip(QString::fromStdString(fn.name));

        auto* a_item = new QTableWidgetItem(
            QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(fn.address)));
        a_item->setFont(mono);

        auto* s_item = new QTableWidgetItem(QStringLiteral("%1 B").arg(fn.size));
        s_item->setFont(mono);

        QStringList tags;
        if (fn.is_entry) tags << QStringLiteral("entry");
        if (fn.is_exported) tags << QStringLiteral("export");
        if (fn.is_initializer) tags << QStringLiteral("init");
        auto* t_item = new QTableWidgetItem(tags.join(QStringLiteral(", ")));

        QString vm_state = QStringLiteral("原生");
        bool is_protected_fn = false;
        if (lock_offsets.count(fn.image_offset) != 0) {
            vm_state = QStringLiteral("密钥锁定 (Lock-to-Key)");
            is_protected_fn = true;
        } else if (auto mit = mut_by_offset.find(fn.image_offset);
                   mit != mut_by_offset.end()) {
            vm_state = QStringLiteral("代码变异 (%1 B)").arg(mit->second);
            is_protected_fn = true;
        } else if (auto it = vm_by_offset.find(fn.image_offset);
                   it != vm_by_offset.end()) {
            const bool is_ultra =
                (it->second.flags & tajimari::targetvm::ENTRY_FLAG_ULTRA) != 0;
            vm_state = QStringLiteral("%1 (VM#%2 PC %3)")
                           .arg(is_ultra ? QStringLiteral("极致 Ultra")
                                         : QStringLiteral("虚拟化"))
                           .arg(it->second.vm_index)
                           .arg(it->second.vm_entry);
            is_protected_fn = true;
        }
        auto* v_item = new QTableWidgetItem(vm_state);
        QFont v_font = mono;
        if (is_protected_fn) v_font.setWeight(QFont::DemiBold);
        v_item->setFont(v_font);

        functions_table_->setItem(r, 0, n_item);
        functions_table_->setItem(r, 1, a_item);
        functions_table_->setItem(r, 2, s_item);
        functions_table_->setItem(r, 3, t_item);
        functions_table_->setItem(r, 4, v_item);
    }
    detail_tabs_->setTabText(2, QStringLiteral("函数表 (%1)").arg(result.functions.size()));

    // Imports
    imports_meta_lbl_->setText(QStringLiteral("导入名范围: %1").arg(info.import_name_ranges.size()));
    imports_table_->setRowCount(static_cast<int>(info.imports.size()));
    for (size_t i = 0; i < info.imports.size(); ++i) {
        const auto& imp = info.imports[i];
        const int r = static_cast<int>(i);
        auto* lib_item = new QTableWidgetItem(QString::fromStdString(imp.library));
        lib_item->setFont(mono);
        auto* sym_item = new QTableWidgetItem(
            imp.by_ordinal ? QStringLiteral("#%1").arg(imp.ordinal)
                           : QString::fromStdString(imp.name));
        sym_item->setFont(mono);
        imports_table_->setItem(r, 0, lib_item);
        imports_table_->setItem(r, 1, sym_item);
    }
    detail_tabs_->setTabText(3, QStringLiteral("导入表 (%1)").arg(info.imports.size()));

    // Exports
    exports_table_->setRowCount(static_cast<int>(info.exports.size()));
    for (size_t i = 0; i < info.exports.size(); ++i) {
        const auto& exp = info.exports[i];
        const int r = static_cast<int>(i);
        auto* n_item = new QTableWidgetItem(QString::fromStdString(exp.name));
        n_item->setFont(mono);
        auto* a_item = new QTableWidgetItem(
            QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(exp.address)));
        a_item->setFont(mono);
        exports_table_->setItem(r, 0, n_item);
        exports_table_->setItem(r, 1, a_item);
    }
    detail_tabs_->setTabText(4, QStringLiteral("导出表 (%1)").arg(info.exports.size()));

    // Virtual files
    const auto& vfiles = result.runtime_config.virtual_files;
    vfiles_table_->setRowCount(static_cast<int>(vfiles.size()));
    for (size_t i = 0; i < vfiles.size(); ++i) {
        const int r = static_cast<int>(i);
        auto* n_item = new QTableWidgetItem(QString::fromStdString(vfiles[i].name));
        n_item->setFont(mono);
        auto* s_item = new QTableWidgetItem(format_bytes_detailed(vfiles[i].data.size()));
        auto* p_item = new QTableWidgetItem(preview_bytes(vfiles[i].data));
        p_item->setFont(mono);
        vfiles_table_->setItem(r, 0, n_item);
        vfiles_table_->setItem(r, 1, s_item);
        vfiles_table_->setItem(r, 2, p_item);
    }
    export_vfile_btn_->setEnabled(!vfiles.empty());
    detail_tabs_->setTabText(5, QStringLiteral("虚拟文件 (%1)").arg(vfiles.size()));
    detail_tabs_->setTabEnabled(5, !vfiles.empty());

    // Target VM
    const bool has_tvm = result.target_vm_bundle.has_value();
    tvm_table_->setRowCount(0);
    if (has_tvm) {
        std::unordered_map<uint64_t, QString> fn_name_by_offset;
        for (const auto& fn : result.functions) {
            fn_name_by_offset.emplace(
                fn.image_offset,
                QString::fromStdString(tajimari::targetvm::demangle_symbol(fn.name)));
        }

        const auto& bundle = *result.target_vm_bundle;
        size_t total_insns = bundle.program.instructions.size();
        for (const auto& extra : bundle.extra_programs) {
            total_insns += extra.instructions.size();
        }
        tvm_summary_lbl_->setText(
            QStringLiteral("%1 | %2 VM · 虚拟化 %3 · 变异 %4 · 锁定 %5 · %6 指令")
                .arg(bundle.selective ? QStringLiteral("按函数保护") : QStringLiteral("全量保护"))
                .arg(bundle.vm_count())
                .arg(bundle.entries.size())
                .arg(bundle.mutated_functions.size())
                .arg(bundle.locked_functions.size())
                .arg(total_insns));
        tvm_table_->setRowCount(static_cast<int>(bundle.entries.size()));
        for (size_t i = 0; i < bundle.entries.size(); ++i) {
            const int r = static_cast<int>(i);
            const uint64_t img_off = bundle.entries[i].image_offset;
            QString fn_label = QStringLiteral("-");
            if (auto it = fn_name_by_offset.find(img_off); it != fn_name_by_offset.end()) {
                fn_label = it->second;
            }
            const bool is_ultra =
                (bundle.entries[i].flags & tajimari::targetvm::ENTRY_FLAG_ULTRA) != 0;
            auto* idx = new QTableWidgetItem(QStringLiteral("VM#%1").arg(bundle.entries[i].vm_index));
            auto* name = new QTableWidgetItem(
                is_ultra ? (fn_label + QStringLiteral(" [Ultra]")) : fn_label);
            auto* off = new QTableWidgetItem(
                QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(img_off)));
            auto* pc = new QTableWidgetItem(QStringLiteral("[%1]").arg(bundle.entries[i].vm_entry));
            auto* sz = new QTableWidgetItem(
                bundle.entries[i].byte_size > 0
                    ? QStringLiteral("%1 B").arg(bundle.entries[i].byte_size)
                    : QStringLiteral("-"));
            idx->setFont(mono);
            name->setFont(mono);
            off->setFont(mono);
            pc->setFont(mono);
            sz->setFont(mono);
            tvm_table_->setItem(r, 0, idx);
            tvm_table_->setItem(r, 1, name);
            tvm_table_->setItem(r, 2, off);
            tvm_table_->setItem(r, 3, pc);
            tvm_table_->setItem(r, 4, sz);
        }
        detail_tabs_->setTabText(
            6, QStringLiteral("目标 VM (%1)").arg(
                   bundle.entries.size() + bundle.mutated_functions.size() +
                   bundle.locked_functions.size()));
    } else {
        tvm_summary_lbl_->clear();
        detail_tabs_->setTabText(6, QStringLiteral("目标 VM"));
    }
    detail_tabs_->setTabEnabled(6, has_tvm);
    tvm_disasm_btn_->setEnabled(has_tvm && !result.target_vm_bundle->program.instructions.empty());

    apply_table_filter(sections_table_, sections_filter_->text());
    apply_table_filter(functions_table_, functions_filter_->text());
    apply_table_filter(imports_table_, imports_filter_->text());
    apply_table_filter(exports_table_, exports_filter_->text());
}

void InspectPage::apply_table_filter(QTableWidget* table, const QString& query) {
    const QString needle = query.trimmed().toLower();
    for (int r = 0; r < table->rowCount(); ++r) {
        if (needle.isEmpty()) {
            table->setRowHidden(r, false);
            continue;
        }
        bool matched = false;
        for (int c = 0; c < table->columnCount(); ++c) {
            if (auto* item = table->item(r, c);
                item && item->text().toLower().contains(needle)) {
                matched = true;
                break;
            }
        }
        table->setRowHidden(r, !matched);
    }
}

void InspectPage::filter_sections(const QString& query) {
    apply_table_filter(sections_table_, query);
}

void InspectPage::filter_functions(const QString& query) {
    apply_table_filter(functions_table_, query);
}

void InspectPage::on_function_selected() {
    if (!current_result_.has_value() || current_payload_bytes_.empty()) return;
    int row = functions_table_->currentRow();
    if (row < 0) {
        const auto selected = functions_table_->selectedItems();
        if (!selected.isEmpty()) row = selected.front()->row();
    }
    if (row < 0 || static_cast<size_t>(row) >= current_result_->functions.size()) {
        return;
    }
    const auto& fn = current_result_->functions[static_cast<size_t>(row)];
    const auto& info = current_result_->binary_info;
    size_t file_off = 0;
    size_t avail = 0;
    for (const auto& sec : info.sections) {
        if (fn.address >= sec.address && fn.address < sec.address + sec.file_size) {
            file_off = static_cast<size_t>(sec.file_offset + (fn.address - sec.address));
            avail = std::min<size_t>(static_cast<size_t>(fn.size),
                                     static_cast<size_t>(sec.file_size - (fn.address - sec.address)));
            break;
        }
    }
    if (avail == 0 || file_off >= current_payload_bytes_.size()) {
        fn_disasm_preview_->setPlainText(QStringLiteral("(无法定位原始字节)"));
        return;
    }
    avail = std::min<size_t>(avail, std::min<size_t>(64, current_payload_bytes_.size() - file_off));
    QStringList lines;
    QString mode_tag;
    if (auto* mode_item = functions_table_->item(row, 4); mode_item && !mode_item->text().isEmpty()) {
        mode_tag = QStringLiteral("  [%1]").arg(mode_item->text());
    }
    lines << QStringLiteral("; %1 @ 0x%2 (%3 B)%4")
                 .arg(QString::fromStdString(tajimari::targetvm::demangle_symbol(fn.name)),
                      QString::fromStdString(tajimari::hex_u64(fn.address)))
                 .arg(fn.size)
                 .arg(mode_tag);
    if (info.architecture == tajimari::binary::Architecture::ARM_64) {
        for (size_t i = 0; i + 4 <= avail; i += 4) {
            const uint32_t w =
                tajimari::read_u32(current_payload_bytes_, file_off + i, "arm64 preview");
            QString mnem = QStringLiteral("insn");
            if (w == 0xD65F03C0U) mnem = QStringLiteral("ret");
            else if (w == 0xD503201FU) mnem = QStringLiteral("nop");
            else if ((w >> 26) == 5U) mnem = QStringLiteral("b ...");
            else if ((w >> 26) == 37U) mnem = QStringLiteral("bl ...");
            else if ((w & 0x9F000000U) == 0x90000000U) mnem = QStringLiteral("adrp");
            else if ((w & 0xFFE0001FU) == 0xD4200000U) mnem = QStringLiteral("brk");
            else if ((w & 0x7F800000U) == 0x52800000U) mnem = QStringLiteral("movz");
            else if ((w & 0x7FC00000U) == 0x11000000U) mnem = QStringLiteral("add #imm");
            else if ((w & 0x7FE0FC00U) == 0x0B000000U) mnem = QStringLiteral("add reg");
            else if ((w & 0x7FE0FC00U) == 0x4B000000U) mnem = QStringLiteral("sub reg");
            else if ((w & 0x7FE0FC00U) == 0x4A000000U) mnem = QStringLiteral("eor reg");
            lines << QStringLiteral("  0x%1:  %2   %3")
                         .arg(QString::fromStdString(tajimari::hex_u64(fn.address + i)))
                         .arg(w, 8, 16, QLatin1Char('0'))
                         .arg(mnem);
        }
    } else {
        for (size_t i = 0; i < avail; i += 16) {
            const size_t chunk = std::min<size_t>(16, avail - i);
            lines << QStringLiteral("  0x%1:  %2")
                         .arg(QString::fromStdString(tajimari::hex_u64(fn.address + i)),
                              QString::fromStdString(tajimari::license::hex_encode(
                                  std::span<const uint8_t>(current_payload_bytes_.data() + file_off + i,
                                                           chunk))));
        }
    }
    fn_disasm_preview_->setPlainText(lines.join(QLatin1Char('\n')));
}

void InspectPage::filter_imports(const QString& query) {
    apply_table_filter(imports_table_, query);
}

void InspectPage::filter_exports(const QString& query) {
    apply_table_filter(exports_table_, query);
}

void InspectPage::export_selected_virtual_file() {
    if (!current_result_.has_value()) return;
    const int row = vfiles_table_->currentRow();
    const auto& vfiles = current_result_->runtime_config.virtual_files;
    if (row < 0 || static_cast<size_t>(row) >= vfiles.size()) return;

    const auto& vf = vfiles[static_cast<size_t>(row)];
    const QString out = QFileDialog::getSaveFileName(
        this, QStringLiteral("导出虚拟文件"),
        QDir::current().filePath(QString::fromStdString(vf.name)));
    if (out.isEmpty()) return;

    try {
        tajimari::platform::write_file(out.toStdString(), vf.data);
        emit status_message(QStringLiteral("已导出: ") + out);
    } catch (const std::exception& e) {
        QMessageBox::critical(this, QStringLiteral("导出失败"), QString::fromUtf8(e.what()));
    }
}

void InspectPage::open_target_vm_in_studio() {
    if (!current_result_.has_value() || !current_result_->target_vm_bundle.has_value()) return;
    emit disassemble_program_requested(
        current_result_->target_vm_bundle->program,
        QFileInfo(current_path_).fileName());
}

}  // namespace tajimari::gui

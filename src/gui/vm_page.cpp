#include "gui/vm_page.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <QCheckBox>
#include <QComboBox>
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
#include <QTableWidget>
#include <QThread>
#include <QVBoxLayout>

#include "gui/vmasm_highlighter.hpp"
#include "tajimari/base.hpp"
#include "tajimari/platform.hpp"

namespace tajimari::gui {

namespace {

constexpr const char* kTemplateGuard = R"(# Tajimari FNV-1a integrity guard
# r0 = base, r1 = size, r5 = expected hash -> returns 0 if ok, 1 if tampered
mov r2, 0xcbf29ce484222325
mov r3, 0
mov r7, 0x100000001b3
loop:
cmp r3, r1
je done
load8 r4, r0, r3
xor r2, r4
mul r2, r7
add r3, 1
jmp loop
done:
cmp r2, r5
je ok
mov r6, 1
ret r6
ok:
mov r6, 0
ret r6
)";

constexpr const char* kTemplateArithmetic = R"(# Arithmetic & branch example
mov r0, 5
mov r1, 7
add r0, r1
mul r0, 2
cmp r0, 24
je matched
ret r0
matched:
mov r2, 0x1337
ret r2
)";

constexpr const char* kTemplateFibonacci = R"(# Iterative Fibonacci (set r0 = N)
mov r1, 0
mov r2, 1
mov r3, 0
loop:
cmp r3, r0
je done
mov r4, r1
add r4, r2
mov r1, r2
mov r2, r4
add r3, 1
jmp loop
done:
ret r1
)";

std::optional<uint64_t> parse_u64(const QString& text) {
    const std::string token = text.trimmed().toStdString();
    if (token.empty()) return std::nullopt;
    try {
        size_t consumed = 0;
        const uint64_t val = std::stoull(token, &consumed, 0);
        if (consumed != token.size()) return std::nullopt;
        return val;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<uint8_t> parse_reg_name(const QString& text) {
    QString s = text.trimmed().toLower();
    if (s.startsWith(QLatin1Char('r'))) s = s.mid(1);
    bool ok = false;
    const unsigned val = s.toUInt(&ok, 10);
    if (!ok || val > 255) return std::nullopt;
    return static_cast<uint8_t>(val);
}

}  // namespace

VmPage::VmPage(QWidget* parent) : QWidget(parent) {
    build_ui();
    editor_->setPlainText(QString::fromUtf8(kTemplateGuard));
    assemble_current_script();
    update_inline_data_fnv_hint();
}

void VmPage::build_ui() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(12, 10, 12, 10);
    root->setSpacing(0);

    auto* hsplit = new QSplitter(Qt::Horizontal, this);
    hsplit->setChildrenCollapsible(false);

    // =========================================================================
    // Left: Assembler
    // =========================================================================
    auto* asm_group = new QGroupBox(QStringLiteral("汇编 (.vmasm)"), hsplit);
    auto* left_lay = new QVBoxLayout(asm_group);
    left_lay->setContentsMargins(8, 8, 8, 8);
    left_lay->setSpacing(6);

    auto* top_bar = new QHBoxLayout();
    top_bar->setSpacing(6);
    template_combo_ = new QComboBox(asm_group);
    template_combo_->addItem(QStringLiteral("模板: FNV-1a 守卫"));
    template_combo_->addItem(QStringLiteral("模板: 算术分支"));
    template_combo_->addItem(QStringLiteral("模板: 斐波那契 (r0=N)"));
    template_combo_->addItem(QStringLiteral("空白"));
    auto* open_asm_btn = new QPushButton(QStringLiteral("打开"), asm_group);
    auto* save_asm_btn = new QPushButton(QStringLiteral("保存"), asm_group);
    top_bar->addWidget(template_combo_, 1);
    top_bar->addWidget(open_asm_btn);
    top_bar->addWidget(save_asm_btn);
    left_lay->addLayout(top_bar);

    editor_ = new QPlainTextEdit(asm_group);
    editor_->setFont(mono_font(11));
    editor_->setLineWrapMode(QPlainTextEdit::NoWrap);
    editor_->setTabStopDistance(24.0);
    highlighter_ = new VmasmHighlighter(editor_->document());
    left_lay->addWidget(editor_, 1);

    auto* asm_bar = new QHBoxLayout();
    asm_bar->setSpacing(6);
    seed_check_ = new QCheckBox(QStringLiteral("Seed:"), asm_group);
    seed_edit_ = new QLineEdit(QStringLiteral("17"), asm_group);
    seed_edit_->setFont(mono_font(10));
    seed_edit_->setMaximumWidth(86);
    seed_edit_->setEnabled(false);
    save_blob_btn_ = new QPushButton(QStringLiteral("导出 .tvm"), asm_group);
    save_blob_btn_->setEnabled(false);
    auto* asm_btn = new QPushButton(QStringLiteral("汇编"), asm_group);
    asm_btn->setProperty("role", "primary");

    asm_bar->addWidget(seed_check_);
    asm_bar->addWidget(seed_edit_);
    asm_bar->addStretch();
    asm_bar->addWidget(save_blob_btn_);
    asm_bar->addWidget(asm_btn);
    left_lay->addLayout(asm_bar);

    connect(template_combo_, qOverload<int>(&QComboBox::activated),
            this, &VmPage::on_template_selected);
    connect(open_asm_btn, &QPushButton::clicked, this, &VmPage::open_script_dialog);
    connect(save_asm_btn, &QPushButton::clicked, this, &VmPage::save_script_dialog);
    connect(seed_check_, &QCheckBox::toggled, seed_edit_, &QWidget::setEnabled);
    connect(asm_btn, &QPushButton::clicked, this, &VmPage::assemble_current_script);
    connect(save_blob_btn_, &QPushButton::clicked, this, &VmPage::save_blob_dialog);

    // =========================================================================
    // Right: Disassembler + Execution
    // =========================================================================
    auto* right_vsplit = new QSplitter(Qt::Vertical, hsplit);
    right_vsplit->setChildrenCollapsible(false);

    // Disassembler
    auto* dis_group = new QGroupBox(QStringLiteral("反汇编"), right_vsplit);
    auto* dis_lay = new QVBoxLayout(dis_group);
    dis_lay->setContentsMargins(8, 8, 8, 8);
    dis_lay->setSpacing(6);

    auto* dis_hdr = new QHBoxLayout();
    dis_hdr->setSpacing(6);
    program_meta_lbl_ = new QLabel(dis_group);
    program_meta_lbl_->setProperty("role", "muted");
    program_meta_lbl_->setFont(mono_font(10));
    auto* open_blob_btn = new QPushButton(QStringLiteral("加载 .tvm..."), dis_group);
    dis_hdr->addWidget(program_meta_lbl_, 1);
    dis_hdr->addWidget(open_blob_btn);
    dis_lay->addLayout(dis_hdr);

    disasm_filter_ = new QLineEdit(dis_group);
    disasm_filter_->setPlaceholderText(QStringLiteral("筛选 PC / 指令 / 操作数..."));
    dis_lay->addWidget(disasm_filter_);

    disasm_table_ = new QTableWidget(0, 4, dis_group);
    disasm_table_->setHorizontalHeaderLabels(
        {QStringLiteral("PC"), QStringLiteral("槽位"), QStringLiteral("指令"), QStringLiteral("操作数")});
    disasm_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    disasm_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    disasm_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    disasm_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    disasm_table_->verticalHeader()->setVisible(false);
    disasm_table_->verticalHeader()->setDefaultSectionSize(22);
    disasm_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    disasm_table_->setAlternatingRowColors(true);
    disasm_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    dis_lay->addWidget(disasm_table_, 1);

    connect(open_blob_btn, &QPushButton::clicked, this, &VmPage::open_blob_dialog);
    connect(disasm_filter_, &QLineEdit::textChanged, this, &VmPage::filter_disassembly);

    // Runner
    auto* run_group = new QGroupBox(QStringLiteral("沙箱运行"), right_vsplit);
    auto* run_lay = new QVBoxLayout(run_group);
    run_lay->setContentsMargins(8, 8, 8, 8);
    run_lay->setSpacing(6);

    auto* mem_row = new QHBoxLayout();
    mem_row->setSpacing(6);
    mem_row->addWidget(new QLabel(QStringLiteral("数据:"), run_group));
    data_mode_combo_ = new QComboBox(run_group);
    data_mode_combo_->addItem(QStringLiteral("无"));
    data_mode_combo_->addItem(QStringLiteral("文本 (r0/r1)"));
    data_mode_combo_->addItem(QStringLiteral("文件 (--data)"));
    data_mode_combo_->setCurrentIndex(1);

    data_text_edit_ = new QLineEdit(QStringLiteral("hello tajimari"), run_group);
    data_text_edit_->setFont(mono_font(10));

    data_file_edit_ = new QLineEdit(run_group);
    data_file_edit_->setFont(mono_font(10));
    data_file_edit_->setVisible(false);
    data_file_browse_ = new QPushButton(QStringLiteral("浏览..."), run_group);
    data_file_browse_->setVisible(false);

    mem_row->addWidget(data_mode_combo_);
    mem_row->addWidget(data_text_edit_, 1);
    mem_row->addWidget(data_file_edit_, 1);
    mem_row->addWidget(data_file_browse_);
    mem_row->addWidget(new QLabel(QStringLiteral("步数:"), run_group));
    limit_edit_ = new QLineEdit(QStringLiteral("50000000"), run_group);
    limit_edit_->setFont(mono_font(10));
    limit_edit_->setFixedWidth(84);
    run_btn_ = new QPushButton(QStringLiteral("运行 VM"), run_group);
    run_btn_->setProperty("role", "primary");
    mem_row->addWidget(limit_edit_);
    mem_row->addWidget(run_btn_);
    run_lay->addLayout(mem_row);

    auto* fnv_row = new QHBoxLayout();
    fnv_row->setSpacing(6);
    data_fnv_hint_ = new QLabel(run_group);
    data_fnv_hint_->setProperty("role", "muted");
    data_fnv_hint_->setFont(mono_font(10));
    data_fill_r5_btn_ = new QPushButton(QStringLiteral("写入 r5"), run_group);
    fnv_row->addWidget(data_fnv_hint_, 1);
    fnv_row->addWidget(data_fill_r5_btn_);
    run_lay->addLayout(fnv_row);

    auto* regs_split = new QSplitter(Qt::Horizontal, run_group);
    regs_split->setChildrenCollapsible(false);

    auto* init_pane = new QWidget(regs_split);
    auto* init_col = new QVBoxLayout(init_pane);
    init_col->setContentsMargins(0, 0, 4, 0);
    init_col->setSpacing(4);
    auto* init_bar = new QHBoxLayout();
    init_bar->setSpacing(4);
    auto* init_lbl = new QLabel(QStringLiteral("初始寄存器"), init_pane);
    init_lbl->setProperty("role", "muted");
    auto* add_reg_btn = new QPushButton(QStringLiteral("+"), init_pane);
    add_reg_btn->setProperty("role", "compact");
    add_reg_btn->setFixedSize(24, 22);
    auto* del_reg_btn = new QPushButton(QStringLiteral("-"), init_pane);
    del_reg_btn->setProperty("role", "compact");
    del_reg_btn->setFixedSize(24, 22);
    init_bar->addWidget(init_lbl, 1);
    init_bar->addWidget(add_reg_btn);
    init_bar->addWidget(del_reg_btn);
    init_col->addLayout(init_bar);

    regs_table_ = new QTableWidget(0, 2, init_pane);
    regs_table_->setHorizontalHeaderLabels({QStringLiteral("寄存器"), QStringLiteral("值")});
    regs_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    regs_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    regs_table_->verticalHeader()->setVisible(false);
    regs_table_->verticalHeader()->setDefaultSectionSize(22);
    regs_table_->setAlternatingRowColors(true);
    init_col->addWidget(regs_table_, 1);

    auto* out_pane = new QWidget(regs_split);
    auto* out_col = new QVBoxLayout(out_pane);
    out_col->setContentsMargins(4, 0, 0, 0);
    out_col->setSpacing(4);
    run_result_lbl_ = new QLabel(QStringLiteral("返回值: -"), out_pane);
    run_result_lbl_->setFont(mono_font(10));
    run_result_lbl_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    out_col->addWidget(run_result_lbl_);

    final_regs_table_ = new QTableWidget(0, 2, out_pane);
    final_regs_table_->setHorizontalHeaderLabels({QStringLiteral("末态寄存器"), QStringLiteral("值")});
    final_regs_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    final_regs_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    final_regs_table_->verticalHeader()->setVisible(false);
    final_regs_table_->verticalHeader()->setDefaultSectionSize(22);
    final_regs_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    final_regs_table_->setAlternatingRowColors(true);
    out_col->addWidget(final_regs_table_, 1);

    regs_split->setStretchFactor(0, 4);
    regs_split->setStretchFactor(1, 6);
    run_lay->addWidget(regs_split, 1);

    connect(data_mode_combo_, qOverload<int>(&QComboBox::currentIndexChanged),
            this, &VmPage::on_data_mode_changed);
    connect(data_file_browse_, &QPushButton::clicked, this, &VmPage::browse_data_file);
    connect(data_text_edit_, &QLineEdit::textChanged, this, &VmPage::update_inline_data_fnv_hint);
    connect(data_file_edit_, &QLineEdit::textChanged, this, &VmPage::update_inline_data_fnv_hint);
    connect(data_fill_r5_btn_, &QPushButton::clicked, this, &VmPage::apply_fnv_to_r5);
    connect(add_reg_btn, &QPushButton::clicked, this, &VmPage::add_register_row);
    connect(del_reg_btn, &QPushButton::clicked, this, &VmPage::remove_register_row);
    connect(run_btn_, &QPushButton::clicked, this, &VmPage::run_current_program);

    hsplit->setStretchFactor(0, 4);
    hsplit->setStretchFactor(1, 6);
    right_vsplit->setStretchFactor(0, 6);
    right_vsplit->setStretchFactor(1, 4);

    root->addWidget(hsplit, 1);
}

void VmPage::set_theme(ThemeMode mode) {
    if (highlighter_) highlighter_->set_theme(mode);
}

void VmPage::on_template_selected(int index) {
    if (index == 0) {
        editor_->setPlainText(QString::fromUtf8(kTemplateGuard));
        data_mode_combo_->setCurrentIndex(1);
    } else if (index == 1) {
        editor_->setPlainText(QString::fromUtf8(kTemplateArithmetic));
        data_mode_combo_->setCurrentIndex(0);
        regs_table_->setRowCount(0);
    } else if (index == 2) {
        editor_->setPlainText(QString::fromUtf8(kTemplateFibonacci));
        data_mode_combo_->setCurrentIndex(0);
        regs_table_->setRowCount(1);
        regs_table_->setItem(0, 0, new QTableWidgetItem(QStringLiteral("r0")));
        regs_table_->setItem(0, 1, new QTableWidgetItem(QStringLiteral("20")));
    } else {
        editor_->clear();
    }
    if (index != 3) assemble_current_script();
}

void VmPage::load_script_file(const QString& path) {
    try {
        const auto bytes = tajimari::platform::read_file(path.toStdString());
        editor_->setPlainText(
            QString::fromUtf8(reinterpret_cast<const char*>(bytes.data()),
                              static_cast<qsizetype>(bytes.size())));
        emit status_message(QStringLiteral("已加载: ") + QFileInfo(path).fileName());
        assemble_current_script();
    } catch (const std::exception& e) {
        QMessageBox::critical(this, QStringLiteral("加载失败"), QString::fromUtf8(e.what()));
    }
}

void VmPage::load_blob_file(const QString& path) {
    try {
        const auto blob = tajimari::platform::read_file(path.toStdString());
        const auto program = tajimari::vm::parse_blob(blob);
        current_blob_ = blob;
        current_program_ = program;
        save_blob_btn_->setEnabled(true);
        populate_program_view(program, QFileInfo(path).fileName(), blob.size());
        emit status_message(QStringLiteral("已加载 Blob: ") + QFileInfo(path).fileName());
    } catch (const std::exception& e) {
        QMessageBox::critical(this, QStringLiteral("解析失败"), QString::fromUtf8(e.what()));
    }
}

void VmPage::load_program(const tajimari::vm::Program& program, const QString& source_label) {
    current_program_ = program;
    current_blob_.clear();
    try {
        if (program.instruction_key == 0) {
            current_blob_ = tajimari::vm::serialize_program(program);
        }
    } catch (...) {
        current_blob_.clear();
    }
    save_blob_btn_->setEnabled(!current_blob_.empty());
    populate_program_view(program, source_label, current_blob_.size());
    emit status_message(QStringLiteral("已载入: ") + source_label);
}

void VmPage::open_script_dialog() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("打开汇编脚本"), QDir::currentPath(),
        QStringLiteral("TJVM Assembly (*.vmasm *.asm *.txt);;All Files (*)"));
    if (!path.isEmpty()) load_script_file(path);
}

void VmPage::save_script_dialog() {
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("保存汇编脚本"),
        QDir::current().filePath(QStringLiteral("script.vmasm")),
        QStringLiteral("TJVM Assembly (*.vmasm);;All Files (*)"));
    if (path.isEmpty()) return;
    try {
        const QByteArray utf8 = editor_->toPlainText().toUtf8();
        tajimari::platform::write_file(
            path.toStdString(),
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(utf8.constData()),
                                     static_cast<size_t>(utf8.size())));
        emit status_message(QStringLiteral("已保存: ") + path);
    } catch (const std::exception& e) {
        QMessageBox::critical(this, QStringLiteral("保存失败"), QString::fromUtf8(e.what()));
    }
}

void VmPage::assemble_current_script() {
    uint64_t seed = 0;
    if (seed_check_->isChecked()) {
        const auto parsed = parse_u64(seed_edit_->text());
        if (!parsed.has_value()) {
            QMessageBox::warning(this, QStringLiteral("Seed 无效"),
                                 QStringLiteral("请输入无符号整数。"));
            return;
        }
        seed = *parsed;
    }

    try {
        const std::vector<uint8_t> blob =
            tajimari::vm::assemble_script(editor_->toPlainText().toStdString(), seed);
        const tajimari::vm::Program program = tajimari::vm::parse_blob(blob);
        current_blob_ = blob;
        current_program_ = program;
        save_blob_btn_->setEnabled(true);
        populate_program_view(program, QStringLiteral("编辑器"), blob.size());
        emit status_message(
            QStringLiteral("汇编完成: %1 指令, %2 B")
                .arg(program.instructions.size())
                .arg(blob.size()));
    } catch (const std::exception& e) {
        QMessageBox::critical(this, QStringLiteral("汇编错误"), QString::fromUtf8(e.what()));
    }
}

void VmPage::open_blob_dialog() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("加载 TJVM Blob"), QDir::currentPath(),
        QStringLiteral("TJVM Blob (*.tvm *.tjvm *.bin);;All Files (*)"));
    if (!path.isEmpty()) load_blob_file(path);
}

void VmPage::save_blob_dialog() {
    if (current_blob_.empty()) return;
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("导出 TJVM Blob"),
        QDir::current().filePath(QStringLiteral("program.tvm")),
        QStringLiteral("TJVM Blob (*.tvm);;All Files (*)"));
    if (path.isEmpty()) return;
    try {
        tajimari::platform::write_file(path.toStdString(), current_blob_);
        emit status_message(QStringLiteral("已导出: ") + path);
    } catch (const std::exception& e) {
        QMessageBox::critical(this, QStringLiteral("导出失败"), QString::fromUtf8(e.what()));
    }
}

void VmPage::populate_program_view(const tajimari::vm::Program& program,
                                   const QString& label,
                                   size_t blob_bytes) {
    bool uses_native = false;
    for (const auto& inst : program.instructions) {
        if (inst.kind == tajimari::vm::Kind::CallNative ||
            inst.kind == tajimari::vm::Kind::CallNativeReg) {
            uses_native = true;
            break;
        }
    }

    QString meta = QStringLiteral("%1 | %2 指令 · %3 寄存器 · %4 Handlers · %5")
                       .arg(label)
                       .arg(program.instructions.size())
                       .arg(program.register_count)
                       .arg(program.handlers.size())
                       .arg(program.backward_direction ? QStringLiteral("反向")
                                                       : QStringLiteral("正向"));
    if (blob_bytes > 0) meta += QStringLiteral(" · ") + format_bytes(blob_bytes);
    if (uses_native) meta += QStringLiteral(" · 含宿主桥调用");
    program_meta_lbl_->setText(meta);

    disasm_table_->setUpdatesEnabled(false);
    disasm_table_->setRowCount(static_cast<int>(program.instructions.size()));
    const QFont mono = mono_font(10);
    for (size_t i = 0; i < program.instructions.size(); ++i) {
        const auto& inst = program.instructions[i];
        const int r = static_cast<int>(i);

        auto* pc_item = new QTableWidgetItem(QString::number(i));
        auto* slot_item = new QTableWidgetItem(QStringLiteral("#%1").arg(inst.handler_index));
        auto* kind_item = new QTableWidgetItem(
            QString::fromStdString(tajimari::vm::kind_name(inst.kind)));
        auto* ops_item = new QTableWidgetItem(format_vm_operands(inst));

        pc_item->setFont(mono);
        slot_item->setFont(mono);
        kind_item->setFont(mono);
        ops_item->setFont(mono);

        disasm_table_->setItem(r, 0, pc_item);
        disasm_table_->setItem(r, 1, slot_item);
        disasm_table_->setItem(r, 2, kind_item);
        disasm_table_->setItem(r, 3, ops_item);
    }
    disasm_table_->setUpdatesEnabled(true);
    filter_disassembly(disasm_filter_->text());
}

void VmPage::filter_disassembly(const QString& query) {
    const QString needle = query.trimmed().toLower();
    disasm_table_->setUpdatesEnabled(false);
    for (int r = 0; r < disasm_table_->rowCount(); ++r) {
        if (needle.isEmpty()) {
            disasm_table_->setRowHidden(r, false);
            continue;
        }
        bool matched = false;
        for (int c = 0; c < disasm_table_->columnCount(); ++c) {
            if (auto* item = disasm_table_->item(r, c);
                item && item->text().toLower().contains(needle)) {
                matched = true;
                break;
            }
        }
        disasm_table_->setRowHidden(r, !matched);
    }
    disasm_table_->setUpdatesEnabled(true);
}

void VmPage::on_data_mode_changed(int index) {
    data_text_edit_->setVisible(index == 1);
    data_file_edit_->setVisible(index == 2);
    data_file_browse_->setVisible(index == 2);
    data_fnv_hint_->setVisible(index != 0);
    data_fill_r5_btn_->setVisible(index != 0);
    update_inline_data_fnv_hint();
}

void VmPage::browse_data_file() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("选择数据文件 (--data)"), QDir::currentPath());
    if (!path.isEmpty()) data_file_edit_->setText(path);
}

void VmPage::update_inline_data_fnv_hint() {
    const int mode = data_mode_combo_->currentIndex();
    if (mode == 1) {
        const QByteArray bytes = data_text_edit_->text().toUtf8();
        const uint64_t hash = tajimari::fnv1a64(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(bytes.constData()),
            static_cast<size_t>(bytes.size())));
        data_fnv_hint_->setText(
            QStringLiteral("%1 B · FNV-1a 0x%2")
                .arg(bytes.size())
                .arg(QString::fromStdString(tajimari::hex_u64(hash))));
        data_fill_r5_btn_->setEnabled(true);
    } else if (mode == 2) {
        const QString p = data_file_edit_->text().trimmed();
        if (!p.isEmpty() && QFileInfo(p).isFile()) {
            try {
                const auto bytes = tajimari::platform::read_file(p.toStdString());
                data_fnv_hint_->setText(
                    QStringLiteral("%1 B · FNV-1a 0x%2")
                        .arg(bytes.size())
                        .arg(QString::fromStdString(tajimari::hex_u64(tajimari::fnv1a64(bytes)))));
                data_fill_r5_btn_->setEnabled(true);
            } catch (...) {
                data_fnv_hint_->setText(QStringLiteral("无法读取文件"));
                data_fill_r5_btn_->setEnabled(false);
            }
        } else {
            data_fnv_hint_->setText(QStringLiteral("未选择数据文件"));
            data_fill_r5_btn_->setEnabled(false);
        }
    }
}

void VmPage::apply_fnv_to_r5() {
    std::vector<uint8_t> bytes;
    const int mode = data_mode_combo_->currentIndex();
    if (mode == 1) {
        const QByteArray raw = data_text_edit_->text().toUtf8();
        bytes.assign(raw.begin(), raw.end());
    } else if (mode == 2) {
        const QString p = data_file_edit_->text().trimmed();
        if (p.isEmpty() || !QFileInfo(p).isFile()) return;
        try {
            bytes = tajimari::platform::read_file(p.toStdString());
        } catch (...) {
            return;
        }
    } else {
        return;
    }

    const QString hex_val =
        QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(tajimari::fnv1a64(bytes)));
    const QFont mono = mono_font(10);
    for (int r = 0; r < regs_table_->rowCount(); ++r) {
        if (auto* item = regs_table_->item(r, 0);
            item && item->text().trimmed().toLower() == QStringLiteral("r5")) {
            auto* v = new QTableWidgetItem(hex_val);
            v->setFont(mono);
            regs_table_->setItem(r, 1, v);
            return;
        }
    }
    const int row = regs_table_->rowCount();
    regs_table_->insertRow(row);
    auto* k = new QTableWidgetItem(QStringLiteral("r5"));
    auto* v = new QTableWidgetItem(hex_val);
    k->setFont(mono);
    v->setFont(mono);
    regs_table_->setItem(row, 0, k);
    regs_table_->setItem(row, 1, v);
}

void VmPage::add_register_row() {
    const int row = regs_table_->rowCount();
    regs_table_->insertRow(row);
    const QFont mono = mono_font(10);
    auto* k = new QTableWidgetItem(QStringLiteral("r%1").arg(row));
    auto* v = new QTableWidgetItem(QStringLiteral("0"));
    k->setFont(mono);
    v->setFont(mono);
    regs_table_->setItem(row, 0, k);
    regs_table_->setItem(row, 1, v);
}

void VmPage::remove_register_row() {
    const int row = regs_table_->currentRow();
    if (row >= 0) regs_table_->removeRow(row);
}

void VmPage::run_current_program() {
    if (running_ || !current_program_.has_value()) return;

    const auto limit_opt = parse_u64(limit_edit_->text());
    if (!limit_opt.has_value() || *limit_opt == 0) {
        QMessageBox::warning(this, QStringLiteral("步数上限无效"),
                             QStringLiteral("请输入大于 0 的整数。"));
        return;
    }

    std::vector<std::pair<uint8_t, uint64_t>> overrides;
    for (int r = 0; r < regs_table_->rowCount(); ++r) {
        auto* k = regs_table_->item(r, 0);
        auto* v = regs_table_->item(r, 1);
        const QString kt = k ? k->text().trimmed() : QString();
        const QString vt = v ? v->text().trimmed() : QString();
        if (kt.isEmpty() && vt.isEmpty()) continue;
        const auto reg = parse_reg_name(kt);
        const auto val = parse_u64(vt);
        if (!reg.has_value() || !val.has_value()) {
            QMessageBox::warning(this, QStringLiteral("寄存器格式无效"),
                                 QStringLiteral("第 %1 行格式错误。").arg(r + 1));
            return;
        }
        if (*reg >= current_program_->register_count) {
            QMessageBox::warning(
                this, QStringLiteral("寄存器越界"),
                QStringLiteral("r%1 超出寄存器数量 (%2)。")
                    .arg(static_cast<unsigned>(*reg))
                    .arg(current_program_->register_count));
            return;
        }
        overrides.emplace_back(*reg, *val);
    }

    const int data_mode = data_mode_combo_->currentIndex();
    bool has_data = false;
    std::vector<uint8_t> data_buf;
    if (data_mode == 1) {
        const QByteArray raw = data_text_edit_->text().toUtf8();
        data_buf.assign(raw.begin(), raw.end());
        has_data = true;
    } else if (data_mode == 2) {
        const QString p = data_file_edit_->text().trimmed();
        if (p.isEmpty() || !QFileInfo(p).isFile()) {
            QMessageBox::warning(this, QStringLiteral("数据文件无效"),
                                 QStringLiteral("请选择有效文件。"));
            return;
        }
        try {
            data_buf = tajimari::platform::read_file(p.toStdString());
            has_data = true;
        } catch (const std::exception& e) {
            QMessageBox::critical(this, QStringLiteral("读取失败"), QString::fromUtf8(e.what()));
            return;
        }
    }

    running_ = true;
    run_btn_->setEnabled(false);
    run_result_lbl_->setText(QStringLiteral("运行中..."));

    const tajimari::vm::Program prog = *current_program_;
    const uint64_t limit = *limit_opt;
    QPointer<VmPage> self(this);

    QThread* worker = QThread::create([self, prog, limit, overrides, has_data,
                                       data = std::move(data_buf)]() mutable {
        try {
            std::vector<uint64_t> regs(prog.register_count, 0);
            tajimari::vm::MemoryWindow window{};
            if (has_data) {
                const uint64_t base = reinterpret_cast<uint64_t>(data.data());
                window = tajimari::vm::MemoryWindow{data.data(), data.size(), base};
                if (prog.register_count > 0) regs[0] = base;
                if (prog.register_count > 1) regs[1] = data.size();
            }
            for (const auto& [reg, val] : overrides) regs[reg] = val;

            std::vector<uint64_t> final_regs;
            uint64_t steps_used = 0;
            const uint64_t result = tajimari::vm::execute_from(
                prog, prog.entry, regs, has_data ? &window : nullptr, limit,
                nullptr, &final_regs, &steps_used);

            QMetaObject::invokeMethod(
                self,
                [self, result, steps_used, final_regs = std::move(final_regs)]() {
                    if (!self) return;
                    self->running_ = false;
                    self->run_btn_->setEnabled(true);
                    self->run_result_lbl_->setText(
                        QStringLiteral("返回值: %1 (0x%2) · %3 步")
                            .arg(result)
                            .arg(QString::fromStdString(tajimari::hex_u64(result)))
                            .arg(steps_used));

                    self->final_regs_table_->setRowCount(0);
                    const QFont mono = mono_font(10);
                    for (size_t i = 0; i < final_regs.size(); ++i) {
                        if (final_regs[i] == 0) continue;
                        const int row = self->final_regs_table_->rowCount();
                        self->final_regs_table_->insertRow(row);
                        auto* r_item = new QTableWidgetItem(QStringLiteral("r%1").arg(i));
                        const QString hex = QStringLiteral("0x") +
                            QString::fromStdString(tajimari::hex_u64(final_regs[i]));
                        const QString display = final_regs[i] <= 0xFFFFULL
                            ? QStringLiteral("%1 (%2)").arg(hex).arg(final_regs[i])
                            : hex;
                        auto* v_item = new QTableWidgetItem(display);
                        v_item->setToolTip(QStringLiteral("%1 (dec: %2)").arg(hex).arg(final_regs[i]));
                        r_item->setFont(mono);
                        v_item->setFont(mono);
                        self->final_regs_table_->setItem(row, 0, r_item);
                        self->final_regs_table_->setItem(row, 1, v_item);
                    }
                    emit self->status_message(
                        QStringLiteral("VM 返回 %1 (%2 步)").arg(result).arg(steps_used));
                },
                Qt::QueuedConnection);
        } catch (const std::exception& error) {
            const QString msg = QString::fromUtf8(error.what());
            QMetaObject::invokeMethod(
                self,
                [self, msg]() {
                    if (!self) return;
                    self->running_ = false;
                    self->run_btn_->setEnabled(true);
                    self->run_result_lbl_->setText(QStringLiteral("异常: ") + msg);
                    emit self->status_message(QStringLiteral("VM 异常: ") + msg);
                    QMessageBox::critical(self, QStringLiteral("VM 运行失败"), msg);
                },
                Qt::QueuedConnection);
        }
    });
    connect(worker, &QThread::finished, worker, &QObject::deleteLater);
    worker->start();
}

}  // namespace tajimari::gui

#include "gui/pack_page.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMetaObject>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QRadioButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QTabWidget>
#include <QTableWidget>
#include <QThread>
#include <QVBoxLayout>

#include "gui/theme.hpp"
#include "tajimari/base.hpp"
#include "tajimari/binary.hpp"
#include "tajimari/license.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/project.hpp"
#include "tajimari/symbols.hpp"

namespace tajimari::gui {

namespace {

bool parse_hex32_str(const QString& text, std::array<uint8_t, 32>& out) {
    std::vector<uint8_t> bytes;
    if (!tajimari::license::hex_decode(text.trimmed().toStdString(), bytes) ||
        bytes.size() != 32) {
        return false;
    }
    std::memcpy(out.data(), bytes.data(), 32);
    return true;
}

std::optional<uint64_t> parse_u64_token(const QString& text) {
    const std::string token = text.trimmed().toStdString();
    if (token.empty()) return std::nullopt;
    try {
        size_t consumed = 0;
        const uint64_t value = std::stoull(token, &consumed, 0);
        if (consumed != token.size()) return std::nullopt;
        return value;
    } catch (...) {
        return std::nullopt;
    }
}

void set_label_state(QLabel* label, const QString& state) {
    label->setProperty("state", state);
    label->style()->unpolish(label);
    label->style()->polish(label);
}

QString function_tags_text(const tajimari::targetvm::FunctionInfo& fn) {
    QStringList tags;
    if (fn.is_entry) tags << QStringLiteral("entry");
    if (fn.is_exported) tags << QStringLiteral("export");
    if (fn.is_initializer) tags << QStringLiteral("init");
    if (!fn.can_hook_native) tags << QStringLiteral("过小(不可原生劫持)");
    return tags.join(QStringLiteral(", "));
}

class TestRunDialog : public QDialog {
public:
    explicit TestRunDialog(const QString& executable_path, QWidget* parent = nullptr)
        : QDialog(parent), exe_path_(executable_path) {
        setWindowTitle(QStringLiteral("试运行产物"));
        resize(640, 420);

        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(12, 10, 12, 10);
        root->setSpacing(8);

        auto* target_lbl = new QLabel(exe_path_, this);
        target_lbl->setFont(mono_font(10));
        target_lbl->setTextInteractionFlags(Qt::TextSelectableByMouse);
        target_lbl->setWordWrap(true);
        root->addWidget(target_lbl);

        auto* args_row = new QHBoxLayout();
        args_row->setSpacing(6);
        args_row->addWidget(new QLabel(QStringLiteral("参数:"), this));
        args_edit_ = new QLineEdit(this);
        args_edit_->setFont(mono_font(10));
        args_edit_->setPlaceholderText(QStringLiteral("可选命令行参数"));
        run_btn_ = new QPushButton(QStringLiteral("运行"), this);
        run_btn_->setProperty("role", "primary");
        stop_btn_ = new QPushButton(QStringLiteral("终止"), this);
        stop_btn_->setEnabled(false);

        args_row->addWidget(args_edit_, 1);
        args_row->addWidget(run_btn_);
        args_row->addWidget(stop_btn_);
        root->addLayout(args_row);

        status_lbl_ = new QLabel(QStringLiteral("未启动"), this);
        status_lbl_->setProperty("role", "muted");
        root->addWidget(status_lbl_);

        output_ = new QPlainTextEdit(this);
        output_->setReadOnly(true);
        output_->setFont(mono_font(10));
        root->addWidget(output_, 1);

        auto* footer = new QHBoxLayout();
        footer->addStretch();
        auto* close_btn = new QPushButton(QStringLiteral("关闭"), this);
        footer->addWidget(close_btn);
        root->addLayout(footer);

        connect(run_btn_, &QPushButton::clicked, this, &TestRunDialog::run_target);
        connect(args_edit_, &QLineEdit::returnPressed, this, &TestRunDialog::run_target);
        connect(stop_btn_, &QPushButton::clicked, this, [this]() {
            if (proc_ && proc_->state() != QProcess::NotRunning) proc_->kill();
        });
        connect(close_btn, &QPushButton::clicked, this, &QDialog::accept);
    }

    ~TestRunDialog() override {
        if (proc_ && proc_->state() != QProcess::NotRunning) {
            proc_->kill();
            proc_->waitForFinished(1000);
        }
    }

private:
    void run_target() {
        if (proc_ && proc_->state() != QProcess::NotRunning) return;
        output_->clear();
        proc_ = new QProcess(this);
        proc_->setProcessChannelMode(QProcess::MergedChannels);

        const QStringList args = QProcess::splitCommand(args_edit_->text());
        status_lbl_->setText(QStringLiteral("运行中..."));
        run_btn_->setEnabled(false);
        stop_btn_->setEnabled(true);

        connect(proc_, &QProcess::readyReadStandardOutput, this, [this]() {
            output_->appendPlainText(QString::fromUtf8(proc_->readAllStandardOutput()));
        });
        connect(proc_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError) {
            status_lbl_->setText(QStringLiteral("启动失败: ") + proc_->errorString());
            run_btn_->setEnabled(true);
            stop_btn_->setEnabled(false);
        });
        connect(proc_, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
                [this](int exit_code, QProcess::ExitStatus exit_status) {
                    const QByteArray rest = proc_->readAllStandardOutput();
                    if (!rest.isEmpty()) {
                        output_->appendPlainText(QString::fromUtf8(rest));
                    }
                    status_lbl_->setText(
                        exit_status == QProcess::NormalExit
                            ? QStringLiteral("退出码: %1").arg(exit_code)
                            : QStringLiteral("异常终止，退出码: %1").arg(exit_code));
                    run_btn_->setEnabled(true);
                    stop_btn_->setEnabled(false);
                });

        proc_->start(exe_path_, args);
    }

    QString exe_path_;
    QLineEdit* args_edit_ = nullptr;
    QPushButton* run_btn_ = nullptr;
    QPushButton* stop_btn_ = nullptr;
    QLabel* status_lbl_ = nullptr;
    QPlainTextEdit* output_ = nullptr;
    QProcess* proc_ = nullptr;
};

}  // namespace

PackPage::PackPage(QWidget* parent) : QWidget(parent) {
    build_ui();
    reset_shell_to_detected();
    update_license_controls();
    update_function_selection_summary();
    update_cli_preview();
}

void PackPage::build_ui() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(12, 10, 12, 10);
    root->setSpacing(8);

    // 1. Files, Project & Symbols (always visible)
    auto* files_group = new QGroupBox(QStringLiteral("输入与工程"), this);
    auto* files_grid = new QGridLayout(files_group);
    files_grid->setContentsMargins(8, 8, 8, 6);
    files_grid->setHorizontalSpacing(6);
    files_grid->setVerticalSpacing(5);

    files_grid->addWidget(new QLabel(QStringLiteral("目标程序:"), files_group), 0, 0);
    auto* input_row = new QHBoxLayout();
    input_row->setContentsMargins(0, 0, 0, 0);
    input_row->setSpacing(6);
    input_edit_ = new QLineEdit(files_group);
    input_edit_->setFont(mono_font(10));
    input_edit_->setPlaceholderText(QStringLiteral("选择或拖入 PE / ELF / Mach-O 可执行文件或动态库"));
    auto* input_browse = new QPushButton(QStringLiteral("浏览..."), files_group);
    inspect_input_btn_ = new QPushButton(QStringLiteral("分析"), files_group);
    inspect_input_btn_->setEnabled(false);
    auto* open_proj_btn = new QPushButton(QStringLiteral("打开工程"), files_group);
    auto* save_proj_btn = new QPushButton(QStringLiteral("保存工程"), files_group);
    input_row->addWidget(input_edit_, 1);
    input_row->addWidget(input_browse);
    input_row->addWidget(inspect_input_btn_);
    input_row->addWidget(open_proj_btn);
    input_row->addWidget(save_proj_btn);
    files_grid->addLayout(input_row, 0, 1);

    input_meta_label_ = new QLabel(files_group);
    input_meta_label_->setProperty("role", "muted");
    input_meta_label_->setFont(mono_font(10));
    input_meta_label_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    input_meta_label_->setVisible(false);
    files_grid->addWidget(input_meta_label_, 1, 1);

    files_grid->addWidget(new QLabel(QStringLiteral("输出路径:"), files_group), 2, 0);
    auto* output_row = new QHBoxLayout();
    output_row->setContentsMargins(0, 0, 0, 0);
    output_row->setSpacing(6);
    output_edit_ = new QLineEdit(files_group);
    output_edit_->setFont(mono_font(10));
    output_edit_->setPlaceholderText(QStringLiteral("默认 <文件名>_protected<扩展名>"));
    auto* output_browse = new QPushButton(QStringLiteral("另存为..."), files_group);
    output_row->addWidget(output_edit_, 1);
    output_row->addWidget(output_browse);
    files_grid->addLayout(output_row, 2, 1);

    files_grid->addWidget(new QLabel(QStringLiteral("原生壳:"), files_group), 3, 0);
    auto* shell_sym_row = new QHBoxLayout();
    shell_sym_row->setContentsMargins(0, 0, 0, 0);
    shell_sym_row->setSpacing(6);
    shell_edit_ = new QLineEdit(files_group);
    shell_edit_->setFont(mono_font(10));
    shell_edit_->setPlaceholderText(QStringLiteral("tajimari_stub 运行时壳 (--shell)"));
    auto* shell_browse = new QPushButton(QStringLiteral("浏览..."), files_group);
    auto* shell_reset = new QPushButton(QStringLiteral("自动"), files_group);
    shell_reset->setToolTip(QStringLiteral("重新定位同目录 tajimari_stub 原生壳"));
    symbols_edit_ = new QLineEdit(files_group);
    symbols_edit_->setFont(mono_font(10));
    symbols_edit_->setPlaceholderText(QStringLiteral("外部符号 (.dSYM/.pdb/.map，可选)"));
    auto* sym_browse = new QPushButton(QStringLiteral("符号..."), files_group);
    shell_sym_row->addWidget(shell_edit_, 3);
    shell_sym_row->addWidget(shell_browse);
    shell_sym_row->addWidget(shell_reset);
    shell_sym_row->addWidget(new QLabel(QStringLiteral("符号:"), files_group));
    shell_sym_row->addWidget(symbols_edit_, 2);
    shell_sym_row->addWidget(sym_browse);
    files_grid->addLayout(shell_sym_row, 3, 1);

    shell_hint_label_ = new QLabel(files_group);
    shell_hint_label_->setProperty("role", "muted");
    shell_hint_label_->setVisible(false);
    files_grid->addWidget(shell_hint_label_, 4, 1);

    files_grid->setColumnStretch(1, 1);
    root->addWidget(files_group);

    connect(input_browse, &QPushButton::clicked, this, &PackPage::browse_input);
    connect(output_browse, &QPushButton::clicked, this, &PackPage::browse_output);
    connect(shell_browse, &QPushButton::clicked, this, &PackPage::browse_shell);
    connect(shell_reset, &QPushButton::clicked, this, &PackPage::reset_shell_to_detected);
    connect(sym_browse, &QPushButton::clicked, this, &PackPage::browse_symbols);
    connect(open_proj_btn, &QPushButton::clicked, this, &PackPage::open_project_dialog);
    connect(save_proj_btn, &QPushButton::clicked, this, &PackPage::save_project_dialog);
    connect(symbols_edit_, &QLineEdit::editingFinished, this, [this]() {
        inspect_input_preview(input_edit_->text().trimmed());
        update_cli_preview();
    });
    connect(input_edit_, &QLineEdit::textChanged, this, &PackPage::on_input_changed);
    connect(output_edit_, &QLineEdit::textEdited, this, [this]() {
        output_manually_edited_ = !output_edit_->text().trimmed().isEmpty();
        update_cli_preview();
    });
    connect(shell_edit_, &QLineEdit::textChanged, this, [this]() {
        refresh_shell_hint();
        update_cli_preview();
    });
    connect(inspect_input_btn_, &QPushButton::clicked, this, [this]() {
        const QString p = input_edit_->text().trimmed();
        if (!p.isEmpty()) emit inspect_requested(p);
    });

    // 2. Main Tabs: [保护配置] + [函数选择 (VMP-style)]
    main_tabs_ = new QTabWidget(this);

    // -------------------------------------------------------------------------
    // Tab 0: 保护配置
    // -------------------------------------------------------------------------
    auto* cfg_scroll = new QScrollArea(main_tabs_);
    cfg_scroll->setWidgetResizable(true);
    cfg_scroll->setFrameShape(QFrame::NoFrame);
    auto* cfg_content = new QWidget(cfg_scroll);
    auto* cfg_lay = new QVBoxLayout(cfg_content);
    cfg_lay->setContentsMargins(6, 6, 6, 6);
    cfg_lay->setSpacing(6);

    // Protection options
    auto* opts_group = new QGroupBox(QStringLiteral("保护选项"), cfg_content);
    auto* opts_lay = new QVBoxLayout(opts_group);
    opts_lay->setContentsMargins(8, 6, 8, 6);
    opts_lay->setSpacing(5);

    auto* cb_grid = new QGridLayout();
    cb_grid->setHorizontalSpacing(18);
    cb_grid->setVerticalSpacing(4);

    target_vm_check_ = new QCheckBox(QStringLiteral("目标函数虚拟化"), opts_group);
    target_vm_check_->setChecked(true);
    target_vm_check_->setToolTip(
        QStringLiteral("翻译用户代码为 TJVM v2 并擦除原机器码（取消等效 --no-target-vm）"));

    vm_guard_check_ = new QCheckBox(QStringLiteral("完整性守卫"), opts_group);
    vm_guard_check_->setChecked(true);
    vm_guard_check_->setToolTip(QStringLiteral("虚拟化 FNV-1a 启动守卫（取消等效 --no-vm）"));

    compress_check_ = new QCheckBox(QStringLiteral("LZSS 压缩"), opts_group);
    compress_check_->setChecked(true);
    compress_check_->setToolTip(QStringLiteral("加密前压缩负载（取消等效 --no-compress）"));

    anti_debug_check_ = new QCheckBox(QStringLiteral("反调试 (--anti-debug)"), opts_group);
    anti_vm_check_ = new QCheckBox(QStringLiteral("反虚拟机 (--anti-vm)"), opts_group);
    memory_prot_check_ = new QCheckBox(QStringLiteral("内存保护 (--memory-protection)"), opts_group);
    import_prot_check_ = new QCheckBox(QStringLiteral("导入保护 (--import-protection)"), opts_group);
    string_prot_check_ = new QCheckBox(QStringLiteral("字符串保护 (--string-protection)"), opts_group);
    resource_prot_check_ = new QCheckBox(QStringLiteral("资源保护 (--resource-protection)"), opts_group);
    resource_prot_check_->setToolTip(QStringLiteral("仅加密 PE .rsrc 资源节"));

    cb_grid->addWidget(target_vm_check_, 0, 0);
    cb_grid->addWidget(anti_debug_check_, 0, 1);
    cb_grid->addWidget(import_prot_check_, 0, 2);
    cb_grid->addWidget(vm_guard_check_, 1, 0);
    cb_grid->addWidget(anti_vm_check_, 1, 1);
    cb_grid->addWidget(string_prot_check_, 1, 2);
    cb_grid->addWidget(compress_check_, 2, 0);
    cb_grid->addWidget(memory_prot_check_, 2, 1);
    cb_grid->addWidget(resource_prot_check_, 2, 2);
    in_place_check_ = new QCheckBox(QStringLiteral("原地注入 (--in-place)"), opts_group);
    in_place_check_->setToolTip(
        QStringLiteral("无壳原地代码变异：直接注入可执行节，支持可执行文件与 .dylib/.so/.dll"));
    cb_grid->addWidget(in_place_check_, 3, 0);
    opts_lay->addLayout(cb_grid);

    auto* vm_row = new QHBoxLayout();
    vm_row->setSpacing(6);
    vm_row->addWidget(new QLabel(QStringLiteral("全量模式:"), opts_group));
    default_mode_combo_ = new QComboBox(opts_group);
    default_mode_combo_->addItem(QStringLiteral("虚拟化 (VM)"), 1);
    default_mode_combo_->addItem(QStringLiteral("极致 (Ultra)"), 3);
    vm_row->addWidget(default_mode_combo_);

    vm_row->addWidget(new QLabel(QStringLiteral("VM 实例:"), opts_group));
    vm_count_spin_ = new QSpinBox(opts_group);
    vm_count_spin_->setRange(1, 8);
    vm_count_spin_->setValue(1);
    vm_count_spin_->setToolTip(QStringLiteral("异构多 VM 实例数 (1..8)"));
    vm_row->addWidget(vm_count_spin_);

    vm_row->addWidget(new QLabel(QStringLiteral("水印:"), opts_group));
    watermark_edit_ = new QLineEdit(opts_group);
    watermark_edit_->setFont(mono_font(10));
    watermark_edit_->setPlaceholderText(QStringLiteral("可选文本或 hex:..."));
    vm_row->addWidget(watermark_edit_, 1);
    opts_lay->addLayout(vm_row);

    auto* scope_row = new QHBoxLayout();
    scope_row->setSpacing(6);
    vm_scope_summary_ = new QLabel(QStringLiteral("虚拟化范围: 全部用户函数"), opts_group);
    vm_scope_summary_->setProperty("role", "muted");
    open_func_tab_btn_ = new QPushButton(QStringLiteral("选择函数..."), opts_group);
    scope_row->addWidget(vm_scope_summary_);
    scope_row->addWidget(open_func_tab_btn_);
    scope_row->addStretch();

    seed_check_ = new QCheckBox(QStringLiteral("固定种子:"), opts_group);
    seed_edit_ = new QLineEdit(opts_group);
    seed_edit_->setFont(mono_font(10));
    seed_edit_->setPlaceholderText(QStringLiteral("十进制或 0x..."));
    seed_edit_->setMaximumWidth(150);
    seed_edit_->setEnabled(false);
    random_seed_btn_ = new QPushButton(QStringLiteral("随机"), opts_group);
    random_seed_btn_->setEnabled(false);

    auto* preset_lbl = new QLabel(QStringLiteral("预设:"), opts_group);
    preset_lbl->setProperty("role", "muted");
    auto* p_std = new QPushButton(QStringLiteral("标准"), opts_group);
    auto* p_hard = new QPushButton(QStringLiteral("增强"), opts_group);
    auto* p_enc = new QPushButton(QStringLiteral("仅加密"), opts_group);

    scope_row->addWidget(seed_check_);
    scope_row->addWidget(seed_edit_);
    scope_row->addWidget(random_seed_btn_);
    scope_row->addSpacing(8);
    scope_row->addWidget(preset_lbl);
    scope_row->addWidget(p_std);
    scope_row->addWidget(p_hard);
    scope_row->addWidget(p_enc);
    opts_lay->addLayout(scope_row);
    cfg_lay->addWidget(opts_group);

    connect(open_func_tab_btn_, &QPushButton::clicked, this, [this]() {
        main_tabs_->setCurrentIndex(1);
    });
    connect(target_vm_check_, &QCheckBox::toggled, this, [this](bool on) {
        open_func_tab_btn_->setEnabled(on);
        main_tabs_->setTabEnabled(1, on);
        update_function_selection_summary();
        update_cli_preview();
    });
    connect(p_std, &QPushButton::clicked, this, &PackPage::apply_preset_standard);
    connect(p_hard, &QPushButton::clicked, this, &PackPage::apply_preset_hardened);
    connect(p_enc, &QPushButton::clicked, this, &PackPage::apply_preset_encrypt_only);
    connect(seed_check_, &QCheckBox::toggled, this, [this](bool on) {
        seed_edit_->setEnabled(on);
        random_seed_btn_->setEnabled(on);
        if (on && seed_edit_->text().trimmed().isEmpty()) generate_random_seed();
        update_cli_preview();
    });
    connect(random_seed_btn_, &QPushButton::clicked, this, &PackPage::generate_random_seed);
    for (QCheckBox* cb : {vm_guard_check_, compress_check_, anti_debug_check_, anti_vm_check_,
                          memory_prot_check_, import_prot_check_, string_prot_check_,
                          resource_prot_check_, in_place_check_}) {
        connect(cb, &QCheckBox::toggled, this, &PackPage::update_cli_preview);
    }
    connect(default_mode_combo_, &QComboBox::currentIndexChanged, this, &PackPage::update_cli_preview);
    connect(vm_count_spin_, qOverload<int>(&QSpinBox::valueChanged), this, &PackPage::update_cli_preview);
    connect(watermark_edit_, &QLineEdit::textChanged, this, &PackPage::update_cli_preview);
    connect(seed_edit_, &QLineEdit::textChanged, this, &PackPage::update_cli_preview);

    // Licensing & Virtual Files side-by-side
    auto* rt_row = new QHBoxLayout();
    rt_row->setSpacing(6);

    auto* lic_group = new QGroupBox(QStringLiteral("许可绑定"), cfg_content);
    auto* lic_lay = new QVBoxLayout(lic_group);
    lic_lay->setContentsMargins(8, 6, 8, 6);
    lic_lay->setSpacing(5);

    auto* lic_mode_row = new QHBoxLayout();
    lic_mode_row->setSpacing(10);
    lic_none_radio_ = new QRadioButton(QStringLiteral("不启用"), lic_group);
    lic_ed25519_radio_ = new QRadioButton(QStringLiteral("Ed25519 公钥"), lic_group);
    lic_hmac_radio_ = new QRadioButton(QStringLiteral("HMAC 密钥"), lic_group);
    lic_none_radio_->setChecked(true);
    lic_key_status_ = new QLabel(lic_group);
    lic_key_status_->setProperty("role", "muted");
    lic_mode_row->addWidget(lic_none_radio_);
    lic_mode_row->addWidget(lic_ed25519_radio_);
    lic_mode_row->addWidget(lic_hmac_radio_);
    lic_mode_row->addStretch();
    lic_mode_row->addWidget(lic_key_status_);
    lic_lay->addLayout(lic_mode_row);

    lic_key_edit_ = new QLineEdit(lic_group);
    lic_key_edit_->setFont(mono_font(10));
    lic_key_edit_->setPlaceholderText(QStringLiteral("64 位十六进制公钥或密钥"));
    lic_lay->addWidget(lic_key_edit_);

    lock_key_edit_ = new QLineEdit(lic_group);
    lock_key_edit_->setFont(mono_font(10));
    lock_key_edit_->setPlaceholderText(QStringLiteral("Lock Key (Ed25519 密钥锁定用，64 位十六进制，可选)"));
    lic_lay->addWidget(lock_key_edit_);

    revoked_edit_ = new QLineEdit(lic_group);
    revoked_edit_->setFont(mono_font(10));
    revoked_edit_->setPlaceholderText(QStringLiteral("吊销串号 / SHA-256（逗号分隔，可选）"));
    lic_lay->addWidget(revoked_edit_);

    auto* lic_btn_row = new QHBoxLayout();
    lic_btn_row->setSpacing(6);
    lic_random_secret_btn_ = new QPushButton(QStringLiteral("随机 32B"), lic_group);
    auto* lic_open_btn = new QPushButton(QStringLiteral("密钥管理..."), lic_group);
    lic_btn_row->addWidget(lic_random_secret_btn_);
    lic_btn_row->addWidget(lic_open_btn);
    lic_btn_row->addStretch();
    lic_lay->addLayout(lic_btn_row);
    lic_lay->addStretch();

    connect(lic_none_radio_, &QRadioButton::toggled, this, &PackPage::update_license_controls);
    connect(lic_ed25519_radio_, &QRadioButton::toggled, this, &PackPage::update_license_controls);
    connect(lic_hmac_radio_, &QRadioButton::toggled, this, &PackPage::update_license_controls);
    connect(lic_key_edit_, &QLineEdit::textChanged, this, &PackPage::update_license_controls);
    connect(lock_key_edit_, &QLineEdit::textChanged, this, &PackPage::update_cli_preview);
    connect(revoked_edit_, &QLineEdit::textChanged, this, &PackPage::update_cli_preview);
    connect(lic_random_secret_btn_, &QPushButton::clicked, this, &PackPage::generate_random_hmac_secret);
    connect(lic_open_btn, &QPushButton::clicked, this, &PackPage::open_license_page_requested);

    auto* vf_group = new QGroupBox(QStringLiteral("虚拟文件"), cfg_content);
    auto* vf_lay = new QVBoxLayout(vf_group);
    vf_lay->setContentsMargins(8, 6, 8, 6);
    vf_lay->setSpacing(5);

    auto* vf_bar = new QHBoxLayout();
    vf_bar->setSpacing(6);
    auto* vf_add = new QPushButton(QStringLiteral("添加..."), vf_group);
    auto* vf_remove = new QPushButton(QStringLiteral("移除"), vf_group);
    auto* vf_clear = new QPushButton(QStringLiteral("清空"), vf_group);
    vf_bar->addWidget(vf_add);
    vf_bar->addWidget(vf_remove);
    vf_bar->addWidget(vf_clear);
    vf_bar->addStretch();
    vf_lay->addLayout(vf_bar);

    vfiles_table_ = new QTableWidget(0, 3, vf_group);
    vfiles_table_->setHorizontalHeaderLabels(
        {QStringLiteral("名称"), QStringLiteral("路径"), QStringLiteral("大小")});
    vfiles_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Interactive);
    vfiles_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    vfiles_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    vfiles_table_->setColumnWidth(0, 110);
    vfiles_table_->verticalHeader()->setVisible(false);
    vfiles_table_->verticalHeader()->setDefaultSectionSize(22);
    vfiles_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    vfiles_table_->setAlternatingRowColors(true);
    vfiles_table_->setFixedHeight(62);
    vf_lay->addWidget(vfiles_table_);

    connect(vf_add, &QPushButton::clicked, this, &PackPage::add_virtual_files);
    connect(vf_remove, &QPushButton::clicked, this, &PackPage::remove_selected_virtual_files);
    connect(vf_clear, &QPushButton::clicked, this, &PackPage::clear_virtual_files);
    connect(vfiles_table_, &QTableWidget::cellChanged, this, &PackPage::update_cli_preview);

    rt_row->addWidget(lic_group, 5);
    rt_row->addWidget(vf_group, 5);
    cfg_lay->addLayout(rt_row);

    // Pack result summary (hidden until packed)
    result_group_ = new QGroupBox(QStringLiteral("打包结果"), cfg_content);
    result_group_->setVisible(false);
    auto* res_lay = new QVBoxLayout(result_group_);
    res_lay->setContentsMargins(8, 6, 8, 6);
    res_lay->setSpacing(5);

    result_summary_ = new QLabel(result_group_);
    result_summary_->setFont(mono_font(10));
    result_summary_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    result_summary_->setWordWrap(true);
    res_lay->addWidget(result_summary_);

    result_warnings_ = new QLabel(result_group_);
    result_warnings_->setWordWrap(true);
    result_warnings_->setVisible(false);
    set_label_state(result_warnings_, QStringLiteral("warn"));
    res_lay->addWidget(result_warnings_);

    auto* res_btns = new QHBoxLayout();
    res_btns->setSpacing(6);
    auto* res_inspect_btn = new QPushButton(QStringLiteral("分析产物"), result_group_);
    auto* res_test_btn = new QPushButton(QStringLiteral("试运行..."), result_group_);
    auto* res_reveal_btn = new QPushButton(QStringLiteral("显示文件"), result_group_);
    res_btns->addWidget(res_inspect_btn);
    res_btns->addWidget(res_test_btn);
    res_btns->addWidget(res_reveal_btn);
    res_btns->addStretch();
    res_lay->addLayout(res_btns);
    cfg_lay->addWidget(result_group_);
    cfg_lay->addStretch();

    connect(res_inspect_btn, &QPushButton::clicked, this, [this]() {
        if (!last_output_path_.isEmpty()) emit inspect_requested(last_output_path_);
    });
    connect(res_test_btn, &QPushButton::clicked, this, &PackPage::open_test_run_dialog);
    connect(res_reveal_btn, &QPushButton::clicked, this, [this]() {
        if (!last_output_path_.isEmpty()) reveal_in_file_manager(last_output_path_);
    });

    cfg_scroll->setWidget(cfg_content);
    main_tabs_->addTab(cfg_scroll, QStringLiteral("保护配置"));

    // -------------------------------------------------------------------------
    // Tab 1: 函数选择 (VMProtect-style per-function mode + Lock-to-Key)
    // -------------------------------------------------------------------------
    auto* fn_tab = new QWidget(main_tabs_);
    auto* fn_lay = new QVBoxLayout(fn_tab);
    fn_lay->setContentsMargins(8, 8, 8, 8);
    fn_lay->setSpacing(6);

    auto* fn_bar = new QHBoxLayout();
    fn_bar->setSpacing(6);
    fn_mode_all_radio_ = new QRadioButton(QStringLiteral("全量保护"), fn_tab);
    fn_mode_selected_radio_ = new QRadioButton(QStringLiteral("按函数配置"), fn_tab);
    fn_mode_all_radio_->setChecked(true);

    fn_filter_edit_ = new QLineEdit(fn_tab);
    fn_filter_edit_->setPlaceholderText(QStringLiteral("筛选函数名或地址..."));

    auto* fn_vm_btn = new QPushButton(QStringLiteral("全选虚拟化"), fn_tab);
    auto* fn_mut_btn = new QPushButton(QStringLiteral("全选变异"), fn_tab);
    auto* fn_ult_btn = new QPushButton(QStringLiteral("全选极致"), fn_tab);
    auto* fn_clr_btn = new QPushButton(QStringLiteral("清空"), fn_tab);
    fn_count_label_ = new QLabel(QStringLiteral("0 函数"), fn_tab);
    fn_count_label_->setProperty("role", "muted");

    fn_bar->addWidget(fn_mode_all_radio_);
    fn_bar->addWidget(fn_mode_selected_radio_);
    fn_bar->addWidget(fn_filter_edit_, 1);
    fn_bar->addWidget(fn_vm_btn);
    fn_bar->addWidget(fn_mut_btn);
    fn_bar->addWidget(fn_ult_btn);
    fn_bar->addWidget(fn_clr_btn);
    fn_bar->addWidget(fn_count_label_);
    fn_lay->addLayout(fn_bar);

    fn_table_ = new QTableWidget(0, 6, fn_tab);
    fn_table_->setHorizontalHeaderLabels(
        {QStringLiteral("保护模式"), QStringLiteral("密钥锁"), QStringLiteral("函数名"),
         QStringLiteral("地址"), QStringLiteral("大小"), QStringLiteral("属性")});
    fn_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    fn_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    fn_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    fn_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    fn_table_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    fn_table_->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    fn_table_->verticalHeader()->setVisible(false);
    fn_table_->verticalHeader()->setDefaultSectionSize(25);
    fn_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    fn_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    fn_table_->setAlternatingRowColors(true);
    fn_lay->addWidget(fn_table_, 1);

    fn_warn_label_ = new QLabel(fn_tab);
    fn_warn_label_->setVisible(false);
    set_label_state(fn_warn_label_, QStringLiteral("warn"));
    fn_lay->addWidget(fn_warn_label_);

    connect(fn_mode_all_radio_, &QRadioButton::toggled, this, &PackPage::on_vm_scope_changed);
    connect(fn_mode_selected_radio_, &QRadioButton::toggled, this, &PackPage::on_vm_scope_changed);
    connect(fn_filter_edit_, &QLineEdit::textChanged, this, &PackPage::filter_functions);
    connect(fn_table_, &QTableWidget::itemChanged, this, &PackPage::on_function_item_changed);
    connect(fn_vm_btn, &QPushButton::clicked, this, [this]() {
        set_visible_functions_mode(tajimari::targetvm::ProtectionMode::Virtualization);
    });
    connect(fn_mut_btn, &QPushButton::clicked, this, [this]() {
        set_visible_functions_mode(tajimari::targetvm::ProtectionMode::Mutation);
    });
    connect(fn_ult_btn, &QPushButton::clicked, this, [this]() {
        set_visible_functions_mode(tajimari::targetvm::ProtectionMode::Ultra);
    });
    connect(fn_clr_btn, &QPushButton::clicked, this, [this]() {
        set_visible_functions_mode(tajimari::targetvm::ProtectionMode::Native);
    });

    main_tabs_->addTab(fn_tab, QStringLiteral("函数选择"));
    root->addWidget(main_tabs_, 1);

    // 3. Bottom CLI Preview & Pack Trigger (always visible)
    auto* cli_row = new QHBoxLayout();
    cli_row->setSpacing(6);
    auto* cli_lbl = new QLabel(QStringLiteral("CLI:"), this);
    cli_lbl->setProperty("role", "muted");
    cli_preview_edit_ = new QLineEdit(this);
    cli_preview_edit_->setReadOnly(true);
    cli_preview_edit_->setFont(mono_font(10));
    auto* cli_copy_btn = new QPushButton(QStringLiteral("复制"), this);
    cli_row->addWidget(cli_lbl);
    cli_row->addWidget(cli_preview_edit_, 1);
    cli_row->addWidget(cli_copy_btn);
    root->addLayout(cli_row);

    auto* run_row = new QHBoxLayout();
    run_row->setSpacing(8);
    progress_bar_ = new QProgressBar(this);
    progress_bar_->setRange(0, 100);
    progress_bar_->setFixedWidth(180);
    progress_bar_->setVisible(false);
    progress_label_ = new QLabel(this);
    progress_label_->setProperty("role", "muted");
    pack_btn_ = new QPushButton(QStringLiteral("开始打包"), this);
    pack_btn_->setProperty("role", "primary");
    pack_btn_->setMinimumWidth(110);

    run_row->addWidget(progress_bar_);
    run_row->addWidget(progress_label_, 1);
    run_row->addWidget(pack_btn_);
    root->addLayout(run_row);

    connect(cli_copy_btn, &QPushButton::clicked, this, &PackPage::copy_cli_command);
    connect(pack_btn_, &QPushButton::clicked, this, &PackPage::start_pack);
}

void PackPage::load_input_file(const QString& path) {
    if (path.isEmpty()) return;
    output_manually_edited_ = false;
    input_edit_->setText(path);
    input_edit_->setCursorPosition(0);
}

void PackPage::load_project_file(const QString& path) {
    if (path.isEmpty()) return;
    try {
        const auto req = tajimari::project::load_project(path.toStdString());
        apply_pack_request(req);
        emit status_message(QStringLiteral("已加载工程: ") + QFileInfo(path).fileName());
    } catch (const std::exception& e) {
        QMessageBox::critical(this, QStringLiteral("打开工程失败"),
                              QString::fromUtf8(e.what()));
    }
}

void PackPage::set_license_public_key(const QString& hex64, const QString& lock_key_hex64) {
    lic_ed25519_radio_->setChecked(true);
    lic_key_edit_->setText(hex64.trimmed());
    lic_key_edit_->setCursorPosition(0);
    if (!lock_key_hex64.trimmed().isEmpty()) {
        lock_key_edit_->setText(lock_key_hex64.trimmed());
        lock_key_edit_->setCursorPosition(0);
    }
    update_license_controls();
}

void PackPage::set_license_secret(const QString& hex64) {
    lic_hmac_radio_->setChecked(true);
    lic_key_edit_->setText(hex64.trimmed());
    lic_key_edit_->setCursorPosition(0);
    update_license_controls();
}

void PackPage::set_custom_shell(const QString& path) {
    if (!path.isEmpty()) {
        shell_edit_->setText(path);
        shell_edit_->setCursorPosition(0);
    }
}

QString PackPage::custom_shell() const {
    const QString cur = shell_edit_->text().trimmed();
    return (cur != detected_shell_path_) ? cur : QString();
}

void PackPage::browse_input() {
    const QString start_dir = input_edit_->text().isEmpty()
        ? QDir::currentPath()
        : QFileInfo(input_edit_->text()).absolutePath();
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("选择待保护的可执行文件"), start_dir);
    if (!path.isEmpty()) load_input_file(path);
}

void PackPage::browse_output() {
    const QString initial = !output_edit_->text().trimmed().isEmpty()
        ? output_edit_->text().trimmed()
        : (!input_edit_->text().trimmed().isEmpty()
               ? QString::fromStdString(tajimari::packager::default_pack_output(
                     input_edit_->text().trimmed().toStdString()))
               : QDir::currentPath());
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("选择输出路径"), initial);
    if (!path.isEmpty()) {
        output_manually_edited_ = true;
        output_edit_->setText(path);
        output_edit_->setCursorPosition(0);
        update_cli_preview();
    }
}

void PackPage::browse_shell() {
    const QString start_dir = shell_edit_->text().isEmpty()
        ? QDir::currentPath()
        : QFileInfo(shell_edit_->text()).absolutePath();
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("选择原生运行时壳 (tajimari_stub / tajimari)"), start_dir);
    if (!path.isEmpty()) {
        shell_edit_->setText(path);
        shell_edit_->setCursorPosition(0);
    }
}

void PackPage::browse_symbols() {
    const QString start_dir = input_edit_->text().isEmpty()
        ? QDir::currentPath()
        : QFileInfo(input_edit_->text()).absolutePath();
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("选择外部符号文件 (.dSYM / .pdb / .map)"), start_dir);
    if (!path.isEmpty()) {
        symbols_edit_->setText(path);
        symbols_edit_->setCursorPosition(0);
        inspect_input_preview(input_edit_->text().trimmed());
        update_cli_preview();
    }
}

void PackPage::open_project_dialog() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("打开 Tajimari 工程"), QDir::currentPath(),
        QStringLiteral("Tajimari Project (*.tjproj);;All Files (*)"));
    if (!path.isEmpty()) load_project_file(path);
}

void PackPage::save_project_dialog() {
    const QString initial = !input_edit_->text().trimmed().isEmpty()
        ? (QFileInfo(input_edit_->text().trimmed()).completeBaseName() +
           QStringLiteral(".tjproj"))
        : QStringLiteral("project.tjproj");
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("保存 Tajimari 工程"), initial,
        QStringLiteral("Tajimari Project (*.tjproj)"));
    if (path.isEmpty()) return;
    try {
        const auto req = build_pack_request(/*validate=*/false);
        tajimari::project::save_project(path.toStdString(), req);
        emit status_message(QStringLiteral("已保存工程: ") + QFileInfo(path).fileName());
    } catch (const std::exception& e) {
        QMessageBox::critical(this, QStringLiteral("保存工程失败"),
                              QString::fromUtf8(e.what()));
    }
}

void PackPage::reset_shell_to_detected() {
    detected_shell_path_ = find_default_shell_executable();
    shell_edit_->setText(detected_shell_path_);
    shell_edit_->setCursorPosition(0);
    refresh_shell_hint();
    update_cli_preview();
}

void PackPage::refresh_shell_hint() {
    const QString path = shell_edit_->text().trimmed();
    const QFileInfo fi(path);
    if (!path.isEmpty() && fi.exists() && fi.isFile()) {
        shell_hint_label_->setVisible(false);
    } else {
        shell_hint_label_->setText(
            QStringLiteral("未检测到原生运行时壳 (tajimari_stub)，请先构建项目或手动指定路径。"));
        set_label_state(shell_hint_label_, QStringLiteral("err"));
        shell_hint_label_->setVisible(true);
    }
}

void PackPage::on_input_changed(const QString& text) {
    const QString trimmed = text.trimmed();
    inspect_input_btn_->setEnabled(!trimmed.isEmpty() && QFileInfo::exists(trimmed));

    if (!output_manually_edited_) {
        if (trimmed.isEmpty()) {
            output_edit_->clear();
        } else {
            output_edit_->setText(QString::fromStdString(
                tajimari::packager::default_pack_output(trimmed.toStdString())));
            output_edit_->setCursorPosition(0);
        }
    }

    inspect_input_preview(trimmed);
    update_cli_preview();
}

void PackPage::inspect_input_preview(const QString& path) {
    discovered_functions_.clear();
    if (path.isEmpty() || !QFileInfo(path).isFile()) {
        input_meta_label_->setVisible(false);
        populate_functions_table();
        return;
    }
    try {
        const auto bytes = tajimari::platform::read_file(path.toStdString());
        if (tajimari::pack::parse_footer(bytes).has_value()) {
            input_meta_label_->setText(
                QStringLiteral("该文件已是 Tajimari 受保护容器 (%1)").arg(format_bytes(bytes.size())));
            set_label_state(input_meta_label_, QStringLiteral("warn"));
            input_meta_label_->setVisible(true);
            populate_functions_table();
            return;
        }
        auto info = tajimari::binary::parse_binary(bytes);
        const std::string explicit_sym = symbols_edit_->text().trimmed().toStdString();
        const std::string sym_path =
            !explicit_sym.empty()
                ? explicit_sym
                : tajimari::symbols::auto_discover_symbols(path.toStdString());
        if (!sym_path.empty()) {
            try {
                const auto ext_syms = tajimari::symbols::load_external_symbols(sym_path, info);
                tajimari::symbols::merge_external_symbols(info, ext_syms);
            } catch (...) {
            }
        }
        discovered_functions_ = tajimari::targetvm::discover_functions(bytes, info);
        populate_functions_table();

        QString status;
        if (!info.is_executable) {
            status = QStringLiteral("共享库 (%1 函数，支持原地注入)")
                         .arg(discovered_functions_.size());
            set_label_state(input_meta_label_, QStringLiteral("warn"));
        } else if (info.format == tajimari::binary::Format::MachO || info.main_entry_point != 0) {
            status = QStringLiteral("%1 个函数").arg(discovered_functions_.size());
            set_label_state(input_meta_label_, QString());
        } else {
            status = QStringLiteral("未发现 main，将回退原生启动");
            set_label_state(input_meta_label_, QStringLiteral("warn"));
        }
        input_meta_label_->setText(
            QStringLiteral("%1 · %2 (%3) · %4 · Entry 0x%5 · %6")
                .arg(QString::fromStdString(tajimari::binary::format_name(info.format)),
                     QString::fromStdString(tajimari::binary::architecture_name(info.architecture)),
                     info.is_64 ? QStringLiteral("64-bit") : QStringLiteral("32-bit"),
                     format_bytes(info.file_size),
                     QString::fromStdString(tajimari::hex_u64(info.entry_point)),
                     status));
        input_meta_label_->setVisible(true);
    } catch (const std::exception& e) {
        input_meta_label_->setText(QStringLiteral("解析失败: ") + QString::fromUtf8(e.what()));
        set_label_state(input_meta_label_, QStringLiteral("err"));
        input_meta_label_->setVisible(true);
        populate_functions_table();
    }
}

void PackPage::populate_functions_table() {
    updating_fn_table_ = true;
    fn_table_->setUpdatesEnabled(false);
    fn_table_->setRowCount(static_cast<int>(discovered_functions_.size()));
    const QFont mono = mono_font(10);

    for (size_t i = 0; i < discovered_functions_.size(); ++i) {
        const auto& fn = discovered_functions_[i];
        const int r = static_cast<int>(i);

        auto* mode_combo = new QComboBox(fn_table_);
        mode_combo->addItem(QStringLiteral("原生"), 0);
        mode_combo->addItem(QStringLiteral("变异"), 2);
        mode_combo->addItem(QStringLiteral("虚拟化"), 1);
        mode_combo->addItem(QStringLiteral("极致"), 3);
        mode_combo->setCurrentIndex(fn_mode_all_radio_->isChecked() ? 2 : 0);
        mode_combo->setProperty("fn_addr", static_cast<qulonglong>(fn.address));
        connect(mode_combo, &QComboBox::currentIndexChanged, this, [this]() {
            if (updating_fn_table_) return;
            if (fn_mode_all_radio_->isChecked()) {
                updating_fn_table_ = true;
                fn_mode_selected_radio_->setChecked(true);
                updating_fn_table_ = false;
            }
            update_function_selection_summary();
            update_cli_preview();
        });

        auto* lock_item = new QTableWidgetItem();
        lock_item->setFlags(Qt::ItemIsUserCheckable | Qt::ItemIsEnabled | Qt::ItemIsSelectable);
        lock_item->setCheckState(Qt::Unchecked);
        lock_item->setData(Qt::UserRole, static_cast<qulonglong>(fn.address));

        const std::string demangled = tajimari::targetvm::demangle_symbol(fn.name);
        auto* name_item = new QTableWidgetItem(QString::fromStdString(demangled));
        name_item->setFont(mono);
        name_item->setToolTip(
            QStringLiteral("符号: %1\n节: %2\n偏移: 0x%3\n大小: %4 B")
                .arg(QString::fromStdString(fn.name),
                     QString::fromStdString(fn.section),
                     QString::fromStdString(tajimari::hex_u64(fn.image_offset)))
                .arg(fn.size));

        auto* addr_item = new QTableWidgetItem(
            QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(fn.address)));
        addr_item->setFont(mono);

        auto* size_item = new QTableWidgetItem(QStringLiteral("%1 B").arg(fn.size));
        size_item->setFont(mono);

        auto* tags_item = new QTableWidgetItem(function_tags_text(fn));

        fn_table_->setCellWidget(r, 0, mode_combo);
        fn_table_->setItem(r, 1, lock_item);
        fn_table_->setItem(r, 2, name_item);
        fn_table_->setItem(r, 3, addr_item);
        fn_table_->setItem(r, 4, size_item);
        fn_table_->setItem(r, 5, tags_item);
    }
    fn_table_->setUpdatesEnabled(true);
    updating_fn_table_ = false;

    filter_functions(fn_filter_edit_->text());
    update_function_selection_summary();
}

void PackPage::on_vm_scope_changed() {
    if (updating_fn_table_) return;
    if (fn_mode_all_radio_->isChecked()) {
        updating_fn_table_ = true;
        for (int r = 0; r < fn_table_->rowCount(); ++r) {
            if (auto* combo = qobject_cast<QComboBox*>(fn_table_->cellWidget(r, 0))) {
                combo->setCurrentIndex(2);  // Virtualization
            }
            if (auto* lock_item = fn_table_->item(r, 1)) {
                lock_item->setCheckState(Qt::Unchecked);
            }
        }
        updating_fn_table_ = false;
    }
    update_function_selection_summary();
    update_cli_preview();
}

void PackPage::filter_functions(const QString& query) {
    const QString needle = query.trimmed().toLower();
    fn_table_->setUpdatesEnabled(false);
    for (int r = 0; r < fn_table_->rowCount(); ++r) {
        if (needle.isEmpty()) {
            fn_table_->setRowHidden(r, false);
            continue;
        }
        bool matched = false;
        for (int c = 2; c < fn_table_->columnCount(); ++c) {
            if (auto* item = fn_table_->item(r, c);
                item && (item->text().toLower().contains(needle) ||
                         item->toolTip().toLower().contains(needle))) {
                matched = true;
                break;
            }
        }
        fn_table_->setRowHidden(r, !matched);
    }
    fn_table_->setUpdatesEnabled(true);
}

void PackPage::on_function_item_changed(QTableWidgetItem* item) {
    if (updating_fn_table_ || item == nullptr || item->column() != 1) return;
    if (fn_mode_all_radio_->isChecked()) {
        updating_fn_table_ = true;
        fn_mode_selected_radio_->setChecked(true);
        updating_fn_table_ = false;
    }
    if (item->checkState() == Qt::Checked) {
        if (auto* combo = qobject_cast<QComboBox*>(fn_table_->cellWidget(item->row(), 0))) {
            const int m = combo->currentData().toInt();
            if (m == 0 || m == 2) {
                updating_fn_table_ = true;
                combo->setCurrentIndex(2);  // Promote Native/Mutation -> Virtualization for Lock-to-Key
                updating_fn_table_ = false;
            }
        }
    }
    update_function_selection_summary();
    update_cli_preview();
}

void PackPage::set_visible_functions_mode(tajimari::targetvm::ProtectionMode mode) {
    updating_fn_table_ = true;
    fn_mode_selected_radio_->setChecked(true);
    int combo_idx = 0;
    if (mode == tajimari::targetvm::ProtectionMode::Mutation) combo_idx = 1;
    else if (mode == tajimari::targetvm::ProtectionMode::Virtualization) combo_idx = 2;
    else if (mode == tajimari::targetvm::ProtectionMode::Ultra) combo_idx = 3;
    for (int r = 0; r < fn_table_->rowCount(); ++r) {
        if (!fn_table_->isRowHidden(r)) {
            if (auto* combo = qobject_cast<QComboBox*>(fn_table_->cellWidget(r, 0))) {
                combo->setCurrentIndex(combo_idx);
            }
            if (mode == tajimari::targetvm::ProtectionMode::Native) {
                if (auto* lock_item = fn_table_->item(r, 1)) {
                    lock_item->setCheckState(Qt::Unchecked);
                }
            }
        }
    }
    updating_fn_table_ = false;
    update_function_selection_summary();
    update_cli_preview();
}

std::vector<tajimari::targetvm::FunctionRule> PackPage::collect_function_rules() const {
    std::vector<tajimari::targetvm::FunctionRule> rules;
    if (!fn_mode_selected_radio_->isChecked()) return rules;
    for (int r = 0; r < fn_table_->rowCount(); ++r) {
        auto* combo = qobject_cast<QComboBox*>(fn_table_->cellWidget(r, 0));
        auto* lock_item = fn_table_->item(r, 1);
        if (!combo || !lock_item) continue;
        const auto mode =
            static_cast<tajimari::targetvm::ProtectionMode>(combo->currentData().toInt());
        const bool locked = (lock_item->checkState() == Qt::Checked);
        if (mode == tajimari::targetvm::ProtectionMode::Native && !locked) continue;
        const uint64_t addr =
            static_cast<uint64_t>(lock_item->data(Qt::UserRole).toULongLong());
        rules.push_back(tajimari::targetvm::FunctionRule{addr, mode, locked});
    }
    return rules;
}

void PackPage::update_function_selection_summary() {
    const size_t total = discovered_functions_.size();
    const bool selective = fn_mode_selected_radio_->isChecked();
    size_t n_mut = 0, n_vm = 0, n_ultra = 0, n_lock = 0, unhookable = 0;

    for (int r = 0; r < fn_table_->rowCount(); ++r) {
        auto* combo = qobject_cast<QComboBox*>(fn_table_->cellWidget(r, 0));
        auto* lock_item = fn_table_->item(r, 1);
        if (!combo || !lock_item) continue;
        const auto mode =
            static_cast<tajimari::targetvm::ProtectionMode>(combo->currentData().toInt());
        const bool locked = (lock_item->checkState() == Qt::Checked);
        if (mode == tajimari::targetvm::ProtectionMode::Mutation) ++n_mut;
        else if (mode == tajimari::targetvm::ProtectionMode::Virtualization) ++n_vm;
        else if (mode == tajimari::targetvm::ProtectionMode::Ultra) ++n_ultra;
        if (locked) ++n_lock;
        if ((mode != tajimari::targetvm::ProtectionMode::Native || locked) &&
            static_cast<size_t>(r) < discovered_functions_.size() &&
            !discovered_functions_[static_cast<size_t>(r)].can_hook_native) {
            ++unhookable;
        }
    }
    const size_t active = n_mut + n_vm + n_ultra;

    if (!target_vm_check_->isChecked() && !in_place_check_->isChecked()) {
        vm_scope_summary_->setText(QStringLiteral("保护范围: 已禁用"));
        main_tabs_->setTabText(1, QStringLiteral("函数选择"));
    } else if (!selective) {
        vm_scope_summary_->setText(
            total > 0 ? QStringLiteral("保护范围: 全量 (%1 函数)").arg(total)
                      : QStringLiteral("保护范围: 全量用户函数"));
        main_tabs_->setTabText(
            1, total > 0 ? QStringLiteral("函数选择 (全部 %1)").arg(total)
                         : QStringLiteral("函数选择"));
    } else {
        vm_scope_summary_->setText(
            QStringLiteral("按函数: 变异 %1 · 虚拟化 %2 · 极致 %3 · 锁定 %4")
                .arg(n_mut).arg(n_vm).arg(n_ultra).arg(n_lock));
        main_tabs_->setTabText(
            1, QStringLiteral("函数选择 (%1/%2)").arg(active).arg(total));
    }

    fn_count_label_->setText(
        selective ? QStringLiteral("已配 %1/%2 (锁 %3)").arg(active).arg(total).arg(n_lock)
                  : QStringLiteral("全部 %1 函数").arg(total));

    if (selective && unhookable > 0 && !in_place_check_->isChecked()) {
        fn_warn_label_->setText(
            QStringLiteral("注意: %1 个已配函数体积小于原生劫持跳板，仅支持被其他虚拟化函数调用或启用原地注入。")
                .arg(unhookable));
        fn_warn_label_->setVisible(true);
    } else {
        fn_warn_label_->setVisible(false);
    }
}

void PackPage::apply_preset_standard() {
    target_vm_check_->setChecked(true);
    vm_guard_check_->setChecked(true);
    compress_check_->setChecked(true);
    anti_debug_check_->setChecked(false);
    anti_vm_check_->setChecked(false);
    memory_prot_check_->setChecked(false);
    import_prot_check_->setChecked(false);
    string_prot_check_->setChecked(false);
    resource_prot_check_->setChecked(false);
}

void PackPage::apply_preset_hardened() {
    target_vm_check_->setChecked(true);
    vm_guard_check_->setChecked(true);
    compress_check_->setChecked(true);
    anti_debug_check_->setChecked(true);
    anti_vm_check_->setChecked(false);
    memory_prot_check_->setChecked(true);
    import_prot_check_->setChecked(true);
    string_prot_check_->setChecked(true);
    resource_prot_check_->setChecked(true);
}

void PackPage::apply_preset_encrypt_only() {
    target_vm_check_->setChecked(false);
    vm_guard_check_->setChecked(true);
    compress_check_->setChecked(true);
    anti_debug_check_->setChecked(false);
    anti_vm_check_->setChecked(false);
    memory_prot_check_->setChecked(false);
    import_prot_check_->setChecked(false);
    string_prot_check_->setChecked(false);
    resource_prot_check_->setChecked(false);
}

void PackPage::generate_random_seed() {
    seed_edit_->setText(
        QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(tajimari::random_u64())));
}

void PackPage::generate_random_hmac_secret() {
    lic_hmac_radio_->setChecked(true);
    lic_key_edit_->setText(
        QString::fromStdString(tajimari::license::hex_encode(tajimari::random_bytes<32>())));
    lic_key_edit_->setCursorPosition(0);
}

void PackPage::add_virtual_files() {
    const QStringList files = QFileDialog::getOpenFileNames(
        this, QStringLiteral("添加虚拟文件"), QDir::currentPath());
    for (const QString& path : files) {
        const QFileInfo fi(path);
        const int row = vfiles_table_->rowCount();
        vfiles_table_->insertRow(row);

        auto* name_item = new QTableWidgetItem(fi.fileName());
        auto* path_item = new QTableWidgetItem(fi.absoluteFilePath());
        path_item->setFlags(path_item->flags() & ~Qt::ItemIsEditable);
        path_item->setFont(mono_font(10));
        auto* size_item = new QTableWidgetItem(format_bytes(static_cast<uint64_t>(fi.size())));
        size_item->setFlags(size_item->flags() & ~Qt::ItemIsEditable);

        vfiles_table_->setItem(row, 0, name_item);
        vfiles_table_->setItem(row, 1, path_item);
        vfiles_table_->setItem(row, 2, size_item);
    }
    update_cli_preview();
}

void PackPage::remove_selected_virtual_files() {
    std::vector<int> rows;
    for (const auto& range : vfiles_table_->selectedRanges()) {
        for (int r = range.topRow(); r <= range.bottomRow(); ++r) rows.push_back(r);
    }
    std::sort(rows.begin(), rows.end(), std::greater<int>());
    rows.erase(std::unique(rows.begin(), rows.end()), rows.end());
    for (int r : rows) vfiles_table_->removeRow(r);
    update_cli_preview();
}

void PackPage::clear_virtual_files() {
    vfiles_table_->setRowCount(0);
    update_cli_preview();
}

void PackPage::update_license_controls() {
    const bool enabled = !lic_none_radio_->isChecked();
    lic_key_edit_->setEnabled(enabled);
    lock_key_edit_->setEnabled(lic_ed25519_radio_->isChecked());
    revoked_edit_->setEnabled(enabled);
    lic_random_secret_btn_->setVisible(lic_hmac_radio_->isChecked());

    if (!enabled) {
        lic_key_status_->clear();
        set_label_state(lic_key_status_, QString());
    } else {
        lic_key_edit_->setPlaceholderText(
            lic_ed25519_radio_->isChecked()
                ? QStringLiteral("64 位十六进制 Ed25519 公钥 (--license-public-key)")
                : QStringLiteral("64 位十六进制 HMAC 密钥 (--license-secret)"));
        std::array<uint8_t, 32> tmp{};
        if (parse_hex32_str(lic_key_edit_->text(), tmp)) {
            lic_key_status_->setText(QStringLiteral("格式有效"));
            set_label_state(lic_key_status_, QStringLiteral("ok"));
        } else {
            lic_key_status_->setText(QStringLiteral("需 64 位十六进制"));
            set_label_state(lic_key_status_, QStringLiteral("warn"));
        }
    }
    update_cli_preview();
}

void PackPage::update_cli_preview() {
    QStringList parts;
    parts << QStringLiteral("tajimari") << QStringLiteral("pack");

    const QString input = input_edit_->text().trimmed();
    parts << (input.isEmpty() ? QStringLiteral("<executable>") : shell_quote_arg(input));

    const QString output = output_edit_->text().trimmed();
    if (!output.isEmpty()) parts << QStringLiteral("-o") << shell_quote_arg(output);
    const QString syms = symbols_edit_->text().trimmed();
    if (!syms.isEmpty()) parts << QStringLiteral("--symbols") << shell_quote_arg(syms);
    if (in_place_check_->isChecked()) parts << QStringLiteral("--in-place");
    if (anti_debug_check_->isChecked()) parts << QStringLiteral("--anti-debug");
    if (anti_vm_check_->isChecked()) parts << QStringLiteral("--anti-vm");
    if (memory_prot_check_->isChecked()) parts << QStringLiteral("--memory-protection");
    if (import_prot_check_->isChecked()) parts << QStringLiteral("--import-protection");
    if (string_prot_check_->isChecked()) parts << QStringLiteral("--string-protection");
    if (resource_prot_check_->isChecked()) parts << QStringLiteral("--resource-protection");
    if (!vm_guard_check_->isChecked()) parts << QStringLiteral("--no-vm");
    if (!target_vm_check_->isChecked()) parts << QStringLiteral("--no-target-vm");
    if (!compress_check_->isChecked()) parts << QStringLiteral("--no-compress");
    if (default_mode_combo_->currentData().toInt() == 3) parts << QStringLiteral("--ultra");
    if (vm_count_spin_->value() > 1) {
        parts << QStringLiteral("--vm-count") << QString::number(vm_count_spin_->value());
    }
    if (!watermark_edit_->text().trimmed().isEmpty()) {
        parts << QStringLiteral("--watermark")
              << shell_quote_arg(watermark_edit_->text().trimmed());
    }

    if (fn_mode_selected_radio_->isChecked()) {
        for (int r = 0; r < fn_table_->rowCount(); ++r) {
            if (static_cast<size_t>(r) >= discovered_functions_.size()) break;
            auto* combo = qobject_cast<QComboBox*>(fn_table_->cellWidget(r, 0));
            auto* lock_item = fn_table_->item(r, 1);
            if (!combo || !lock_item) continue;
            const auto mode =
                static_cast<tajimari::targetvm::ProtectionMode>(combo->currentData().toInt());
            const bool locked = (lock_item->checkState() == Qt::Checked);
            const auto& fn = discovered_functions_[static_cast<size_t>(r)];
            const QString spec =
                fn.name.rfind("sub_", 0) == 0
                    ? (QStringLiteral("0x") + QString::fromStdString(tajimari::hex_u64(fn.address)))
                    : QString::fromStdString(fn.name);
            if (mode == tajimari::targetvm::ProtectionMode::Mutation) {
                parts << QStringLiteral("--mutate-function") << shell_quote_arg(spec);
            } else if (mode == tajimari::targetvm::ProtectionMode::Virtualization) {
                parts << QStringLiteral("--virtualize-function") << shell_quote_arg(spec);
            } else if (mode == tajimari::targetvm::ProtectionMode::Ultra) {
                parts << QStringLiteral("--ultra-function") << shell_quote_arg(spec);
            }
            if (locked) {
                parts << QStringLiteral("--lock-function") << shell_quote_arg(spec);
            }
        }
    }

    if (seed_check_->isChecked() && !seed_edit_->text().trimmed().isEmpty()) {
        parts << QStringLiteral("--seed") << shell_quote_arg(seed_edit_->text().trimmed());
    }
    if (lic_ed25519_radio_->isChecked() && !lic_key_edit_->text().trimmed().isEmpty()) {
        parts << QStringLiteral("--license-public-key")
              << shell_quote_arg(lic_key_edit_->text().trimmed());
        if (!lock_key_edit_->text().trimmed().isEmpty()) {
            parts << QStringLiteral("--lock-key")
                  << shell_quote_arg(lock_key_edit_->text().trimmed());
        }
    } else if (lic_hmac_radio_->isChecked() && !lic_key_edit_->text().trimmed().isEmpty()) {
        parts << QStringLiteral("--license-secret")
              << shell_quote_arg(lic_key_edit_->text().trimmed());
    }
    if (!lic_none_radio_->isChecked() && !revoked_edit_->text().trimmed().isEmpty()) {
        const QStringList items =
            revoked_edit_->text().split(QLatin1Char(','), Qt::SkipEmptyParts);
        for (const QString& item : items) {
            const QString t = item.trimmed();
            if (!t.isEmpty()) parts << QStringLiteral("--revoke-serial") << shell_quote_arg(t);
        }
    }
    for (int r = 0; r < vfiles_table_->rowCount(); ++r) {
        auto* n = vfiles_table_->item(r, 0);
        auto* p = vfiles_table_->item(r, 1);
        if (n && p && !n->text().trimmed().isEmpty() && !p->text().trimmed().isEmpty()) {
            parts << QStringLiteral("--virtual-file")
                  << shell_quote_arg(n->text().trimmed() + QLatin1Char('=') + p->text().trimmed());
        }
    }
    const QString shell = shell_edit_->text().trimmed();
    if (!in_place_check_->isChecked() && !shell.isEmpty() && shell != detected_shell_path_) {
        parts << QStringLiteral("--shell") << shell_quote_arg(shell);
    }

    cli_preview_edit_->setText(parts.join(QLatin1Char(' ')));
    cli_preview_edit_->setCursorPosition(0);
}

tajimari::packager::PackRequest PackPage::build_pack_request(
    bool validate, QString* error_out) const {
    auto fail = [&](const QString& msg) {
        if (error_out) *error_out = msg;
        return tajimari::packager::PackRequest{};
    };
    const QString input = input_edit_->text().trimmed();
    if (validate && (input.isEmpty() || !QFileInfo(input).isFile())) {
        return fail(QStringLiteral("请选择有效的目标可执行文件或动态库。"));
    }
    const QString shell_path = shell_edit_->text().trimmed();
    if (validate && !in_place_check_->isChecked() &&
        (shell_path.isEmpty() || !QFileInfo(shell_path).isFile())) {
        return fail(QStringLiteral("请先构建 tajimari_stub 或指定有效的原生壳路径。"));
    }

    tajimari::packager::PackRequest req;
    req.input_path = input.toStdString();
    req.output_path = output_edit_->text().trimmed().toStdString();
    req.shell_path = shell_path.toStdString();
    req.symbols_path = symbols_edit_->text().trimmed().toStdString();
    req.compress = compress_check_->isChecked();
    req.virtualize_guard = vm_guard_check_->isChecked();
    req.target_vm = target_vm_check_->isChecked();
    req.anti_debug = anti_debug_check_->isChecked();
    req.anti_vm = anti_vm_check_->isChecked();
    req.memory_protection = memory_prot_check_->isChecked();
    req.import_protection = import_prot_check_->isChecked();
    req.string_protection = string_prot_check_->isChecked();
    req.resource_protection = resource_prot_check_->isChecked();
    req.in_place = in_place_check_->isChecked();
    req.default_vm_mode = static_cast<tajimari::targetvm::ProtectionMode>(
        default_mode_combo_->currentData().toInt());
    req.vm_count = static_cast<uint32_t>(vm_count_spin_->value());

    const QString wm = watermark_edit_->text().trimmed();
    if (!wm.isEmpty()) {
        req.watermark = tajimari::project::parse_watermark_spec(wm.toStdString());
    }

    if (fn_mode_selected_radio_->isChecked()) {
        req.function_rules = collect_function_rules();
        if (validate && req.function_rules.empty()) {
            return fail(QStringLiteral("当前为“按函数配置”模式，请至少为一个函数选择保护模式，或切换回“全量保护”。"));
        }
    }

    if (seed_check_->isChecked()) {
        const auto parsed_seed = parse_u64_token(seed_edit_->text());
        if (validate && !parsed_seed.has_value()) {
            return fail(QStringLiteral("请输入有效的 64 位无符号整数种子。"));
        }
        if (parsed_seed.has_value()) req.seed = *parsed_seed;
    }

    if (lic_ed25519_radio_->isChecked()) {
        std::array<uint8_t, 32> key{};
        if (parse_hex32_str(lic_key_edit_->text(), key)) {
            req.license_public_key = key;
        } else if (validate) {
            return fail(QStringLiteral("Ed25519 公钥需为 64 位十六进制。"));
        }
        if (!lock_key_edit_->text().trimmed().isEmpty()) {
            std::array<uint8_t, 32> lk{};
            if (parse_hex32_str(lock_key_edit_->text(), lk)) {
                req.lock_key = lk;
            } else if (validate) {
                return fail(QStringLiteral("Lock Key 需为 64 位十六进制。"));
            }
        }
    } else if (lic_hmac_radio_->isChecked()) {
        std::array<uint8_t, 32> key{};
        if (parse_hex32_str(lic_key_edit_->text(), key)) {
            req.license_secret = key;
        } else if (validate) {
            return fail(QStringLiteral("HMAC 密钥需为 64 位十六进制。"));
        }
    }

    if (!lic_none_radio_->isChecked() && !revoked_edit_->text().trimmed().isEmpty()) {
        const QStringList items =
            revoked_edit_->text().split(QLatin1Char(','), Qt::SkipEmptyParts);
        for (const QString& item : items) {
            const std::string t = item.trimmed().toStdString();
            if (t.empty()) continue;
            std::array<uint8_t, 32> h{};
            if (parse_hex32_str(QString::fromStdString(t), h)) {
                req.revoked_serial_hashes.push_back(h);
            } else {
                req.revoked_serial_hashes.push_back(tajimari::license::serial_hash(t));
            }
        }
    }

    for (int r = 0; r < vfiles_table_->rowCount(); ++r) {
        auto* n = vfiles_table_->item(r, 0);
        auto* p = vfiles_table_->item(r, 1);
        const QString vname = n ? n->text().trimmed() : QString();
        const QString vpath = p ? p->text().trimmed() : QString();
        if (validate && (vname.isEmpty() || vpath.isEmpty())) {
            return fail(QStringLiteral("第 %1 行虚拟名称或路径为空。").arg(r + 1));
        }
        if (!vname.isEmpty() && !vpath.isEmpty()) {
            req.virtual_files.emplace_back(vname.toStdString(), vpath.toStdString());
        }
    }
    return req;
}

void PackPage::apply_pack_request(const tajimari::packager::PackRequest& req) {
    symbols_edit_->setText(QString::fromStdString(req.symbols_path));
    output_manually_edited_ = !req.output_path.empty();
    input_edit_->setText(QString::fromStdString(req.input_path));
    if (!req.output_path.empty()) {
        output_edit_->setText(QString::fromStdString(req.output_path));
    }
    if (!req.shell_path.empty()) {
        shell_edit_->setText(QString::fromStdString(req.shell_path));
    }
    compress_check_->setChecked(req.compress);
    vm_guard_check_->setChecked(req.virtualize_guard);
    target_vm_check_->setChecked(req.target_vm);
    anti_debug_check_->setChecked(req.anti_debug);
    anti_vm_check_->setChecked(req.anti_vm);
    memory_prot_check_->setChecked(req.memory_protection);
    import_prot_check_->setChecked(req.import_protection);
    string_prot_check_->setChecked(req.string_protection);
    resource_prot_check_->setChecked(req.resource_protection);
    in_place_check_->setChecked(req.in_place);
    default_mode_combo_->setCurrentIndex(
        req.default_vm_mode == tajimari::targetvm::ProtectionMode::Ultra ? 1 : 0);
    vm_count_spin_->setValue(static_cast<int>(std::clamp<uint32_t>(req.vm_count, 1, 8)));

    if (!req.watermark.empty()) {
        bool printable = true;
        for (uint8_t b : req.watermark) {
            if (b < 0x20 || b > 0x7E) { printable = false; break; }
        }
        watermark_edit_->setText(
            printable ? QString::fromUtf8(reinterpret_cast<const char*>(req.watermark.data()),
                                          static_cast<qsizetype>(req.watermark.size()))
                      : (QStringLiteral("hex:") +
                         QString::fromStdString(tajimari::license::hex_encode(req.watermark))));
    } else {
        watermark_edit_->clear();
    }

    seed_check_->setChecked(req.seed.has_value());
    if (req.seed.has_value()) {
        seed_edit_->setText(QString::number(*req.seed));
    }
    if (req.license_public_key.has_value()) {
        lic_ed25519_radio_->setChecked(true);
        lic_key_edit_->setText(
            QString::fromStdString(tajimari::license::hex_encode(*req.license_public_key)));
        if (req.lock_key.has_value()) {
            lock_key_edit_->setText(
                QString::fromStdString(tajimari::license::hex_encode(*req.lock_key)));
        }
    } else if (req.license_secret.has_value()) {
        lic_hmac_radio_->setChecked(true);
        lic_key_edit_->setText(
            QString::fromStdString(tajimari::license::hex_encode(*req.license_secret)));
    } else {
        lic_none_radio_->setChecked(true);
    }

    QStringList rev_list;
    for (const auto& h : req.revoked_serial_hashes) {
        rev_list << QString::fromStdString(tajimari::license::hex_encode(h));
    }
    revoked_edit_->setText(rev_list.join(QStringLiteral(", ")));

    vfiles_table_->setRowCount(0);
    for (const auto& [name, path] : req.virtual_files) {
        const int r = vfiles_table_->rowCount();
        vfiles_table_->insertRow(r);
        vfiles_table_->setItem(r, 0, new QTableWidgetItem(QString::fromStdString(name)));
        auto* pi = new QTableWidgetItem(QString::fromStdString(path));
        pi->setFont(mono_font(10));
        vfiles_table_->setItem(r, 1, pi);
        const QFileInfo fi(QString::fromStdString(path));
        vfiles_table_->setItem(r, 2, new QTableWidgetItem(format_bytes(static_cast<uint64_t>(fi.size()))));
    }

    if (!req.function_rules.empty()) {
        updating_fn_table_ = true;
        fn_mode_selected_radio_->setChecked(true);
        for (int r = 0; r < fn_table_->rowCount(); ++r) {
            auto* combo = qobject_cast<QComboBox*>(fn_table_->cellWidget(r, 0));
            auto* lock_item = fn_table_->item(r, 1);
            if (!combo || !lock_item) continue;
            combo->setCurrentIndex(0);
            lock_item->setCheckState(Qt::Unchecked);
            const uint64_t addr =
                static_cast<uint64_t>(lock_item->data(Qt::UserRole).toULongLong());
            for (const auto& rule : req.function_rules) {
                if (rule.address == addr) {
                    int idx = 0;
                    if (rule.mode == tajimari::targetvm::ProtectionMode::Mutation) idx = 1;
                    else if (rule.mode == tajimari::targetvm::ProtectionMode::Virtualization) idx = 2;
                    else if (rule.mode == tajimari::targetvm::ProtectionMode::Ultra) idx = 3;
                    combo->setCurrentIndex(idx);
                    lock_item->setCheckState(rule.lock_to_key ? Qt::Checked : Qt::Unchecked);
                    break;
                }
            }
        }
        updating_fn_table_ = false;
    } else {
        fn_mode_all_radio_->setChecked(true);
    }

    update_license_controls();
    update_function_selection_summary();
    update_cli_preview();
}

void PackPage::copy_cli_command() {
    QApplication::clipboard()->setText(cli_preview_edit_->text());
    emit status_message(QStringLiteral("已复制 CLI 命令"));
}

void PackPage::set_busy(bool busy) {
    busy_ = busy;
    pack_btn_->setEnabled(!busy);
    progress_bar_->setVisible(busy);
    if (busy) progress_bar_->setValue(0);
}

void PackPage::start_pack() {
    if (busy_) return;

    QString err;
    tajimari::packager::PackRequest req;
    try {
        req = build_pack_request(/*validate=*/true, &err);
    } catch (const std::exception& e) {
        err = QString::fromUtf8(e.what());
    }
    if (!err.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("参数校验失败"), err);
        return;
    }

    set_busy(true);
    progress_label_->setText(QStringLiteral("正在打包..."));

    QPointer<PackPage> self(this);
    QThread* worker = QThread::create([self, req]() {
        try {
            const auto result = tajimari::packager::pack_executable(
                req, {},
                [self](int percent, const std::string& stage) {
                    const QString msg = QString::fromStdString(stage);
                    QMetaObject::invokeMethod(
                        self,
                        [self, percent, msg]() {
                            if (!self) return;
                            self->progress_bar_->setValue(percent);
                            self->progress_label_->setText(msg);
                        },
                        Qt::QueuedConnection);
                });

            QMetaObject::invokeMethod(
                self,
                [self, result]() {
                    if (!self) return;
                    self->set_busy(false);
                    self->progress_label_->setText(
                        QStringLiteral("完成: ") +
                        QFileInfo(QString::fromStdString(result.output_path)).fileName());
                    self->show_pack_result(result);
                    self->main_tabs_->setCurrentIndex(0);
                    emit self->status_message(
                        QStringLiteral("已生成: ") + QString::fromStdString(result.output_path));
                },
                Qt::QueuedConnection);
        } catch (const std::exception& error) {
            const QString err_msg = QString::fromUtf8(error.what());
            QMetaObject::invokeMethod(
                self,
                [self, err_msg]() {
                    if (!self) return;
                    self->set_busy(false);
                    self->progress_label_->setText(QStringLiteral("失败"));
                    emit self->status_message(QStringLiteral("打包失败: ") + err_msg);
                    QMessageBox::critical(self, QStringLiteral("打包失败"), err_msg);
                },
                Qt::QueuedConnection);
        }
    });
    connect(worker, &QThread::finished, worker, &QObject::deleteLater);
    worker->start();
}

void PackPage::show_pack_result(const tajimari::packager::PackResult& result) {
    last_output_path_ = QString::fromStdString(result.output_path);
    result_group_->setVisible(true);

    QStringList lines;
    lines << QStringLiteral("输出: %1 (%2)")
                 .arg(last_output_path_, format_bytes(result.output_file_size));
    if (result.in_place) {
        lines << QStringLiteral("原地注入: %1 个变异函数 (%2) @ 0x%3 · 体积 %4 -> %5")
                     .arg(result.mutated_functions)
                     .arg(format_bytes(result.injected_code_bytes))
                     .arg(QString::fromStdString(tajimari::hex_u64(result.injected_section_va)))
                     .arg(format_bytes(result.original_size),
                          format_bytes(result.output_file_size));
        lines << QStringLiteral("模式: 原地节注入（无运行时壳，零临时文件）");
    } else {
        const double ratio =
            result.original_size > 0
                ? (100.0 * static_cast<double>(result.footer.payload_size) /
                   static_cast<double>(result.original_size))
                : 100.0;
        lines << QStringLiteral("负载: %1 -> %2 (%3%)   |   VM 守卫: %4   |   FNV-1a: 0x%5")
                     .arg(format_bytes(result.original_size),
                          format_bytes(result.footer.payload_size),
                          QString::number(ratio, 'f', 1),
                          result.footer.vm_size > 0 ? format_bytes(result.footer.vm_size)
                                                    : QStringLiteral("关闭"),
                          QString::fromStdString(tajimari::hex_u64(result.footer.fnv_hash)));
        if (result.footer.target_vm_size > 0) {
            lines << QStringLiteral("目标保护 (%1): %2 VM · 虚拟化 %3 · 变异 %4 · 锁定 %5 · %6 指令 (%7)")
                         .arg(result.selective_vm ? QStringLiteral("按函数") : QStringLiteral("全量"))
                         .arg(result.vm_instances)
                         .arg(result.target_vm_functions)
                         .arg(result.mutated_functions)
                         .arg(result.locked_functions)
                         .arg(result.target_vm_instructions)
                         .arg(format_bytes(result.footer.target_vm_size));
        }
        lines << QStringLiteral("模式: %1")
                     .arg(QString::fromStdString(tajimari::packager::flags_text(result.footer.flags)));
    }
    result_summary_->setText(lines.join(QLatin1Char('\n')));

    if (!result.warnings.empty()) {
        QStringList warns;
        for (const std::string& w : result.warnings) {
            warns << QStringLiteral("注意: ") + QString::fromStdString(w);
        }
        result_warnings_->setText(warns.join(QLatin1Char('\n')));
        result_warnings_->setVisible(true);
    } else {
        result_warnings_->setVisible(false);
    }
}

void PackPage::open_test_run_dialog() {
    if (last_output_path_.isEmpty() || !QFileInfo::exists(last_output_path_)) return;
    TestRunDialog dlg(last_output_path_, this);
    dlg.exec();
}

}  // namespace tajimari::gui

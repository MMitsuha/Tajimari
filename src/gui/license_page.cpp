#include "gui/license_page.hpp"

#include <array>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QDate>
#include <QDateEdit>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QSpinBox>
#include <QTabWidget>
#include <QTableWidget>
#include <QVBoxLayout>

#include "gui/theme.hpp"
#include "tajimari/base.hpp"
#include "tajimari/ed25519.hpp"
#include "tajimari/license.hpp"

namespace tajimari::gui {

namespace {

bool decode_hex32(const QString& text, std::array<uint8_t, 32>& out) {
    std::vector<uint8_t> bytes;
    if (!tajimari::license::hex_decode(text.trimmed().toStdString(), bytes) ||
        bytes.size() != 32) {
        return false;
    }
    std::memcpy(out.data(), bytes.data(), 32);
    return true;
}

tajimari::license::Date to_license_date(const QDate& d) {
    return tajimari::license::Date{
        static_cast<uint16_t>(d.year()),
        static_cast<uint8_t>(d.month()),
        static_cast<uint8_t>(d.day()),
    };
}

QString format_license_date(const tajimari::license::Date& d) {
    if (!tajimari::license::date_is_set(d)) return QStringLiteral("无限制");
    return QStringLiteral("%1-%2-%3")
        .arg(d.year, 4, 10, QLatin1Char('0'))
        .arg(d.month, 2, 10, QLatin1Char('0'))
        .arg(d.day, 2, 10, QLatin1Char('0'));
}

QString serial_state_description(int state) {
    if (state == tajimari::license::kSerialOk) {
        return QStringLiteral("有效 (TAJIMARI_SERIAL_OK)");
    }
    QStringList flags;
    if (state & tajimari::license::kSerialCorrupted) flags << QStringLiteral("CORRUPTED");
    if (state & tajimari::license::kSerialInvalid) flags << QStringLiteral("INVALID");
    if (state & tajimari::license::kSerialRevoked) flags << QStringLiteral("REVOKED");
    if (state & tajimari::license::kSerialExpired) flags << QStringLiteral("EXPIRED");
    if (state & tajimari::license::kSerialTimeLimitExceeded) flags << QStringLiteral("TIME_LIMIT_EXCEEDED");
    if (state & tajimari::license::kSerialHwidMismatch) flags << QStringLiteral("HWID_MISMATCH");
    if (state & tajimari::license::kSerialBuildExpired) flags << QStringLiteral("BUILD_EXPIRED");
    return flags.isEmpty() ? QStringLiteral("0x%1").arg(state, 0, 16)
                           : QStringLiteral("无效: ") + flags.join(QStringLiteral(", "));
}

void add_table_kv(QTableWidget* table, const QString& k, const QString& v, bool mono = false) {
    const int r = table->rowCount();
    table->insertRow(r);
    table->setItem(r, 0, new QTableWidgetItem(k));
    auto* val = new QTableWidgetItem(v);
    if (mono) val->setFont(mono_font(10));
    table->setItem(r, 1, val);
}

void set_state_prop(QLabel* lbl, const QString& state) {
    lbl->setProperty("state", state);
    lbl->style()->unpolish(lbl);
    lbl->style()->polish(lbl);
}

}  // namespace

LicensePage::LicensePage(QWidget* parent) : QWidget(parent) {
    current_hwid_ = QString::fromStdString(tajimari::license::current_hwid());
    build_ui();
    update_generate_mode();
    update_generate_cli_preview();
}

void LicensePage::build_ui() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(12, 10, 12, 10);
    root->setSpacing(8);

    // Top HWID row
    auto* hwid_row = new QHBoxLayout();
    hwid_row->setSpacing(6);
    hwid_row->addWidget(new QLabel(QStringLiteral("本机 HWID:"), this));
    hwid_display_ = new QLineEdit(current_hwid_, this);
    hwid_display_->setReadOnly(true);
    hwid_display_->setFont(mono_font(10));
    hwid_display_->setCursorPosition(0);
    auto* copy_hwid_btn = new QPushButton(QStringLiteral("复制"), this);
    hwid_row->addWidget(hwid_display_, 1);
    hwid_row->addWidget(copy_hwid_btn);
    root->addLayout(hwid_row);

    connect(copy_hwid_btn, &QPushButton::clicked, this, &LicensePage::copy_hwid);

    tabs_ = new QTabWidget(this);

    // =========================================================================
    // Tab 1: Keygen
    // =========================================================================
    auto* kg_tab = new QWidget(tabs_);
    auto* kg_lay = new QVBoxLayout(kg_tab);
    kg_lay->setContentsMargins(10, 10, 10, 10);
    kg_lay->setSpacing(10);

    auto* ed_group = new QGroupBox(QStringLiteral("Ed25519 密钥对 (TJE1)"), kg_tab);
    auto* ed_grid = new QGridLayout(ed_group);
    ed_grid->setContentsMargins(8, 8, 8, 8);
    ed_grid->setHorizontalSpacing(6);
    ed_grid->setVerticalSpacing(6);

    ed_grid->addWidget(new QLabel(QStringLiteral("种子:"), ed_group), 0, 0);
    kg_seed_edit_ = new QLineEdit(ed_group);
    kg_seed_edit_->setFont(mono_font(10));
    kg_seed_edit_->setPlaceholderText(QStringLiteral("留空随机生成，或输入 64 位十六进制种子"));
    auto* kg_gen_btn = new QPushButton(QStringLiteral("生成 Ed25519"), ed_group);
    kg_gen_btn->setProperty("role", "primary");
    ed_grid->addWidget(kg_seed_edit_, 0, 1);
    ed_grid->addWidget(kg_gen_btn, 0, 2, 1, 2);

    ed_grid->addWidget(new QLabel(QStringLiteral("私钥:"), ed_group), 1, 0);
    kg_priv_edit_ = new QLineEdit(ed_group);
    kg_priv_edit_->setReadOnly(true);
    kg_priv_edit_->setFont(mono_font(10));
    auto* copy_priv_btn = new QPushButton(QStringLiteral("复制"), ed_group);
    auto* use_priv_btn = new QPushButton(QStringLiteral("用于签发"), ed_group);
    ed_grid->addWidget(kg_priv_edit_, 1, 1);
    ed_grid->addWidget(copy_priv_btn, 1, 2);
    ed_grid->addWidget(use_priv_btn, 1, 3);

    ed_grid->addWidget(new QLabel(QStringLiteral("公钥:"), ed_group), 2, 0);
    kg_pub_edit_ = new QLineEdit(ed_group);
    kg_pub_edit_->setReadOnly(true);
    kg_pub_edit_->setFont(mono_font(10));
    auto* copy_pub_btn = new QPushButton(QStringLiteral("复制"), ed_group);
    auto* apply_pub_btn = new QPushButton(QStringLiteral("应用到打包"), ed_group);
    ed_grid->addWidget(kg_pub_edit_, 2, 1);
    ed_grid->addWidget(copy_pub_btn, 2, 2);
    ed_grid->addWidget(apply_pub_btn, 2, 3);

    ed_grid->addWidget(new QLabel(QStringLiteral("Lock Key:"), ed_group), 3, 0);
    kg_lock_edit_ = new QLineEdit(ed_group);
    kg_lock_edit_->setReadOnly(true);
    kg_lock_edit_->setFont(mono_font(10));
    kg_lock_edit_->setPlaceholderText(QStringLiteral("由私钥派生的 Lock-to-Key 加密密钥"));
    auto* copy_lock_btn = new QPushButton(QStringLiteral("复制"), ed_group);
    ed_grid->addWidget(kg_lock_edit_, 3, 1);
    ed_grid->addWidget(copy_lock_btn, 3, 2, 1, 2);
    ed_grid->setColumnStretch(1, 1);
    kg_lay->addWidget(ed_group);

    connect(kg_gen_btn, &QPushButton::clicked, this, &LicensePage::generate_ed25519_keypair);
    connect(copy_priv_btn, &QPushButton::clicked, this, [this]() {
        if (!kg_priv_edit_->text().isEmpty()) {
            QApplication::clipboard()->setText(kg_priv_edit_->text());
            emit status_message(QStringLiteral("已复制 Ed25519 私钥"));
        }
    });
    connect(copy_pub_btn, &QPushButton::clicked, this, [this]() {
        if (!kg_pub_edit_->text().isEmpty()) {
            QApplication::clipboard()->setText(kg_pub_edit_->text());
            emit status_message(QStringLiteral("已复制 Ed25519 公钥"));
        }
    });
    connect(copy_lock_btn, &QPushButton::clicked, this, [this]() {
        if (!kg_lock_edit_->text().isEmpty()) {
            QApplication::clipboard()->setText(kg_lock_edit_->text());
            emit status_message(QStringLiteral("已复制 Lock Key"));
        }
    });
    connect(use_priv_btn, &QPushButton::clicked, this, [this]() {
        if (kg_priv_edit_->text().isEmpty()) return;
        gen_ed25519_radio_->setChecked(true);
        gen_key_edit_->setText(kg_priv_edit_->text());
        gen_key_edit_->setCursorPosition(0);
        tabs_->setCurrentIndex(1);
    });
    connect(apply_pub_btn, &QPushButton::clicked, this, [this]() {
        if (!kg_pub_edit_->text().isEmpty()) {
            emit apply_public_key_to_pack(kg_pub_edit_->text(), kg_lock_edit_->text());
        }
    });

    auto* hmac_group = new QGroupBox(QStringLiteral("HMAC-SHA256 密钥 (TJ1 兼容)"), kg_tab);
    auto* hmac_row = new QHBoxLayout(hmac_group);
    hmac_row->setContentsMargins(8, 8, 8, 8);
    hmac_row->setSpacing(6);
    kg_hmac_edit_ = new QLineEdit(hmac_group);
    kg_hmac_edit_->setReadOnly(true);
    kg_hmac_edit_->setFont(mono_font(10));
    auto* gen_hmac_btn = new QPushButton(QStringLiteral("随机生成"), hmac_group);
    auto* copy_hmac_btn = new QPushButton(QStringLiteral("复制"), hmac_group);
    auto* use_hmac_btn = new QPushButton(QStringLiteral("用于签发"), hmac_group);
    auto* apply_hmac_btn = new QPushButton(QStringLiteral("应用到打包"), hmac_group);
    hmac_row->addWidget(kg_hmac_edit_, 1);
    hmac_row->addWidget(gen_hmac_btn);
    hmac_row->addWidget(copy_hmac_btn);
    hmac_row->addWidget(use_hmac_btn);
    hmac_row->addWidget(apply_hmac_btn);
    kg_lay->addWidget(hmac_group);
    kg_lay->addStretch();

    connect(gen_hmac_btn, &QPushButton::clicked, this, &LicensePage::generate_hmac_secret);
    connect(copy_hmac_btn, &QPushButton::clicked, this, [this]() {
        if (!kg_hmac_edit_->text().isEmpty()) {
            QApplication::clipboard()->setText(kg_hmac_edit_->text());
            emit status_message(QStringLiteral("已复制 HMAC 密钥"));
        }
    });
    connect(use_hmac_btn, &QPushButton::clicked, this, [this]() {
        if (kg_hmac_edit_->text().isEmpty()) return;
        gen_hmac_radio_->setChecked(true);
        gen_key_edit_->setText(kg_hmac_edit_->text());
        gen_key_edit_->setCursorPosition(0);
        tabs_->setCurrentIndex(1);
    });
    connect(apply_hmac_btn, &QPushButton::clicked, this, [this]() {
        if (!kg_hmac_edit_->text().isEmpty()) emit apply_secret_to_pack(kg_hmac_edit_->text());
    });

    tabs_->addTab(kg_tab, QStringLiteral("密钥生成"));

    // =========================================================================
    // Tab 2: Generate Serial
    // =========================================================================
    auto* gen_tab = new QWidget(tabs_);
    auto* gen_lay = new QVBoxLayout(gen_tab);
    gen_lay->setContentsMargins(10, 10, 10, 10);
    gen_lay->setSpacing(8);

    auto* mode_row = new QHBoxLayout();
    mode_row->setSpacing(14);
    gen_ed25519_radio_ = new QRadioButton(QStringLiteral("Ed25519 私钥 (TJE1)"), gen_tab);
    gen_hmac_radio_ = new QRadioButton(QStringLiteral("HMAC 密钥 (TJ1)"), gen_tab);
    gen_ed25519_radio_->setChecked(true);
    mode_row->addWidget(gen_ed25519_radio_);
    mode_row->addWidget(gen_hmac_radio_);
    mode_row->addStretch();
    gen_lay->addLayout(mode_row);

    auto* form = new QGridLayout();
    form->setHorizontalSpacing(8);
    form->setVerticalSpacing(6);

    gen_key_lbl_ = new QLabel(QStringLiteral("私钥:"), gen_tab);
    gen_key_edit_ = new QLineEdit(gen_tab);
    gen_key_edit_->setFont(mono_font(10));
    form->addWidget(gen_key_lbl_, 0, 0);
    form->addWidget(gen_key_edit_, 0, 1, 1, 3);

    form->addWidget(new QLabel(QStringLiteral("用户名:"), gen_tab), 1, 0);
    gen_user_edit_ = new QLineEdit(gen_tab);
    form->addWidget(gen_user_edit_, 1, 1);

    form->addWidget(new QLabel(QStringLiteral("邮箱:"), gen_tab), 1, 2);
    gen_email_edit_ = new QLineEdit(gen_tab);
    form->addWidget(gen_email_edit_, 1, 3);

    gen_expire_check_ = new QCheckBox(QStringLiteral("过期日期:"), gen_tab);
    gen_expire_date_ = new QDateEdit(QDate::currentDate().addYears(1), gen_tab);
    gen_expire_date_->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    gen_expire_date_->setCalendarPopup(true);
    gen_expire_date_->setEnabled(false);
    form->addWidget(gen_expire_check_, 2, 0);
    form->addWidget(gen_expire_date_, 2, 1);

    gen_maxbuild_check_ = new QCheckBox(QStringLiteral("最大构建日:"), gen_tab);
    gen_maxbuild_date_ = new QDateEdit(QDate::currentDate().addYears(1), gen_tab);
    gen_maxbuild_date_->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    gen_maxbuild_date_->setCalendarPopup(true);
    gen_maxbuild_date_->setEnabled(false);
    form->addWidget(gen_maxbuild_check_, 2, 2);
    form->addWidget(gen_maxbuild_date_, 2, 3);

    form->addWidget(new QLabel(QStringLiteral("绑定 HWID:"), gen_tab), 3, 0);
    auto* hwid_in_row = new QHBoxLayout();
    hwid_in_row->setSpacing(4);
    gen_hwid_edit_ = new QLineEdit(gen_tab);
    gen_hwid_edit_->setFont(mono_font(10));
    gen_hwid_edit_->setPlaceholderText(QStringLiteral("留空不限制"));
    auto* fill_hwid_btn = new QPushButton(QStringLiteral("本机"), gen_tab);
    hwid_in_row->addWidget(gen_hwid_edit_, 1);
    hwid_in_row->addWidget(fill_hwid_btn);
    form->addLayout(hwid_in_row, 3, 1);

    form->addWidget(new QLabel(QStringLiteral("时长限制 (分):"), gen_tab), 3, 2);
    gen_runtime_spin_ = new QSpinBox(gen_tab);
    gen_runtime_spin_->setRange(0, 1000000);
    gen_runtime_spin_->setSpecialValueText(QStringLiteral("0 (不限制)"));
    form->addWidget(gen_runtime_spin_, 3, 3);

    form->addWidget(new QLabel(QStringLiteral("用户数据 Hex:"), gen_tab), 4, 0);
    auto* data_row = new QHBoxLayout();
    data_row->setSpacing(6);
    gen_data_edit_ = new QLineEdit(gen_tab);
    gen_data_edit_->setFont(mono_font(10));
    gen_data_edit_->setPlaceholderText(QStringLiteral("可选，最多 255 字节"));
    gen_data_count_ = new QLabel(QStringLiteral("0 / 255 B"), gen_tab);
    gen_data_count_->setProperty("role", "muted");
    data_row->addWidget(gen_data_edit_, 1);
    data_row->addWidget(gen_data_count_);
    form->addLayout(data_row, 4, 1, 1, 3);

    form->setColumnStretch(1, 1);
    form->setColumnStretch(3, 1);
    gen_lay->addLayout(form);

    auto* gen_act_row = new QHBoxLayout();
    gen_act_row->setSpacing(6);
    gen_cli_preview_ = new QLineEdit(gen_tab);
    gen_cli_preview_->setReadOnly(true);
    gen_cli_preview_->setFont(mono_font(10));
    auto* copy_gen_cli_btn = new QPushButton(QStringLiteral("复制 CLI"), gen_tab);
    auto* gen_serial_btn = new QPushButton(QStringLiteral("签发串号"), gen_tab);
    gen_serial_btn->setProperty("role", "primary");
    gen_act_row->addWidget(gen_cli_preview_, 1);
    gen_act_row->addWidget(copy_gen_cli_btn);
    gen_act_row->addWidget(gen_serial_btn);
    gen_lay->addLayout(gen_act_row);

    auto* out_hdr = new QHBoxLayout();
    out_hdr->setSpacing(6);
    out_hdr->addWidget(new QLabel(QStringLiteral("串号输出:"), gen_tab));
    out_hdr->addStretch();
    auto* copy_serial_btn = new QPushButton(QStringLiteral("复制串号"), gen_tab);
    auto* send_verify_btn = new QPushButton(QStringLiteral("去验证"), gen_tab);
    out_hdr->addWidget(copy_serial_btn);
    out_hdr->addWidget(send_verify_btn);
    gen_lay->addLayout(out_hdr);

    gen_output_edit_ = new QPlainTextEdit(gen_tab);
    gen_output_edit_->setReadOnly(true);
    gen_output_edit_->setFont(mono_font(10));
    gen_output_edit_->setMaximumHeight(90);
    gen_lay->addWidget(gen_output_edit_);
    gen_lay->addStretch();

    connect(gen_ed25519_radio_, &QRadioButton::toggled, this, &LicensePage::update_generate_mode);
    connect(gen_hmac_radio_, &QRadioButton::toggled, this, &LicensePage::update_generate_mode);
    connect(gen_expire_check_, &QCheckBox::toggled, gen_expire_date_, &QWidget::setEnabled);
    connect(gen_maxbuild_check_, &QCheckBox::toggled, gen_maxbuild_date_, &QWidget::setEnabled);
    connect(fill_hwid_btn, &QPushButton::clicked, this, [this]() {
        gen_hwid_edit_->setText(current_hwid_);
        gen_hwid_edit_->setCursorPosition(0);
    });
    connect(gen_data_edit_, &QLineEdit::textChanged, this, [this]() {
        update_user_data_counter();
        update_generate_cli_preview();
    });
    for (QLineEdit* le : {gen_key_edit_, gen_user_edit_, gen_email_edit_, gen_hwid_edit_}) {
        connect(le, &QLineEdit::textChanged, this, &LicensePage::update_generate_cli_preview);
    }
    connect(gen_expire_check_, &QCheckBox::toggled, this, &LicensePage::update_generate_cli_preview);
    connect(gen_maxbuild_check_, &QCheckBox::toggled, this, &LicensePage::update_generate_cli_preview);
    connect(gen_expire_date_, &QDateEdit::dateChanged, this, &LicensePage::update_generate_cli_preview);
    connect(gen_maxbuild_date_, &QDateEdit::dateChanged, this, &LicensePage::update_generate_cli_preview);
    connect(gen_runtime_spin_, qOverload<int>(&QSpinBox::valueChanged),
            this, &LicensePage::update_generate_cli_preview);
    connect(copy_gen_cli_btn, &QPushButton::clicked, this, [this]() {
        QApplication::clipboard()->setText(gen_cli_preview_->text());
        emit status_message(QStringLiteral("已复制 CLI 命令"));
    });
    connect(gen_serial_btn, &QPushButton::clicked, this, &LicensePage::generate_serial);
    connect(copy_serial_btn, &QPushButton::clicked, this, [this]() {
        const QString s = gen_output_edit_->toPlainText().trimmed();
        if (!s.isEmpty()) {
            QApplication::clipboard()->setText(s);
            emit status_message(QStringLiteral("已复制串号"));
        }
    });
    connect(send_verify_btn, &QPushButton::clicked, this, &LicensePage::send_serial_to_verifier);

    tabs_->addTab(gen_tab, QStringLiteral("签发串号"));

    // =========================================================================
    // Tab 3: Verify Serial
    // =========================================================================
    auto* ver_tab = new QWidget(tabs_);
    auto* ver_lay = new QVBoxLayout(ver_tab);
    ver_lay->setContentsMargins(10, 10, 10, 10);
    ver_lay->setSpacing(8);

    ver_serial_edit_ = new QPlainTextEdit(ver_tab);
    ver_serial_edit_->setFont(mono_font(10));
    ver_serial_edit_->setFixedHeight(64);
    ver_serial_edit_->setPlaceholderText(QStringLiteral("粘贴 TJE1.... 或 TJ1.... 串号"));
    ver_lay->addWidget(ver_serial_edit_);

    auto* ver_grid = new QGridLayout();
    ver_grid->setHorizontalSpacing(8);
    ver_grid->setVerticalSpacing(6);

    auto* ver_mode_row = new QHBoxLayout();
    ver_mode_row->setSpacing(14);
    ver_ed25519_radio_ = new QRadioButton(QStringLiteral("Ed25519 公钥 (TJE1)"), ver_tab);
    ver_hmac_radio_ = new QRadioButton(QStringLiteral("HMAC 密钥 (TJ1)"), ver_tab);
    ver_ed25519_radio_->setChecked(true);
    ver_mode_row->addWidget(ver_ed25519_radio_);
    ver_mode_row->addWidget(ver_hmac_radio_);
    ver_mode_row->addStretch();
    ver_grid->addLayout(ver_mode_row, 0, 0, 1, 4);

    ver_key_lbl_ = new QLabel(QStringLiteral("公钥:"), ver_tab);
    ver_key_edit_ = new QLineEdit(ver_tab);
    ver_key_edit_->setFont(mono_font(10));
    ver_grid->addWidget(ver_key_lbl_, 1, 0);
    ver_grid->addWidget(ver_key_edit_, 1, 1, 1, 3);

    ver_grid->addWidget(new QLabel(QStringLiteral("模拟 HWID:"), ver_tab), 2, 0);
    ver_hwid_edit_ = new QLineEdit(current_hwid_, ver_tab);
    ver_hwid_edit_->setFont(mono_font(10));
    ver_hwid_edit_->setCursorPosition(0);
    ver_grid->addWidget(ver_hwid_edit_, 2, 1);

    ver_grid->addWidget(new QLabel(QStringLiteral("构建日期:"), ver_tab), 2, 2);
    ver_build_date_ = new QDateEdit(QDate::currentDate(), ver_tab);
    ver_build_date_->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    ver_build_date_->setCalendarPopup(true);
    ver_grid->addWidget(ver_build_date_, 2, 3);

    ver_grid->addWidget(new QLabel(QStringLiteral("已运行 (分):"), ver_tab), 3, 0);
    ver_elapsed_spin_ = new QSpinBox(ver_tab);
    ver_elapsed_spin_->setRange(0, 1000000);
    ver_grid->addWidget(ver_elapsed_spin_, 3, 1);

    auto* verify_btn = new QPushButton(QStringLiteral("验证串号"), ver_tab);
    verify_btn->setProperty("role", "primary");
    ver_grid->addWidget(verify_btn, 3, 2, 1, 2);
    ver_grid->setColumnStretch(1, 1);
    ver_grid->setColumnStretch(3, 1);
    ver_lay->addLayout(ver_grid);

    ver_status_label_ = new QLabel(ver_tab);
    ver_status_label_->setProperty("role", "muted");
    ver_status_label_->setVisible(false);
    ver_lay->addWidget(ver_status_label_);

    ver_result_table_ = new QTableWidget(0, 2, ver_tab);
    ver_result_table_->setHorizontalHeaderLabels({QStringLiteral("字段"), QStringLiteral("值")});
    ver_result_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    ver_result_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    ver_result_table_->verticalHeader()->setVisible(false);
    ver_result_table_->verticalHeader()->setDefaultSectionSize(23);
    ver_result_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    ver_result_table_->setAlternatingRowColors(true);
    ver_lay->addWidget(ver_result_table_, 1);

    connect(ver_serial_edit_, &QPlainTextEdit::textChanged, this, &LicensePage::on_verify_serial_changed);
    connect(ver_ed25519_radio_, &QRadioButton::toggled, this, [this](bool checked) {
        ver_key_lbl_->setText(checked ? QStringLiteral("公钥:") : QStringLiteral("密钥:"));
    });
    connect(verify_btn, &QPushButton::clicked, this, &LicensePage::verify_serial);

    tabs_->addTab(ver_tab, QStringLiteral("验证串号"));
    root->addWidget(tabs_, 1);
}

void LicensePage::copy_hwid() {
    QApplication::clipboard()->setText(current_hwid_);
    emit status_message(QStringLiteral("已复制本机 HWID"));
}

void LicensePage::generate_ed25519_keypair() {
    tajimari::ed25519::Seed seed{};
    const QString seed_txt = kg_seed_edit_->text().trimmed();
    if (!seed_txt.isEmpty()) {
        if (!decode_hex32(seed_txt, seed)) {
            QMessageBox::warning(this, QStringLiteral("种子无效"),
                                 QStringLiteral("种子须为 64 位十六进制字符。"));
            return;
        }
    } else {
        seed = tajimari::random_bytes<32>();
    }
    const auto pub = tajimari::ed25519::public_key_from_seed(seed);
    const auto lock_k = tajimari::license::derive_code_key(seed);
    kg_priv_edit_->setText(QString::fromStdString(tajimari::license::hex_encode(seed)));
    kg_priv_edit_->setCursorPosition(0);
    kg_pub_edit_->setText(QString::fromStdString(tajimari::license::hex_encode(pub)));
    kg_pub_edit_->setCursorPosition(0);
    kg_lock_edit_->setText(QString::fromStdString(tajimari::license::hex_encode(lock_k)));
    kg_lock_edit_->setCursorPosition(0);
    emit status_message(QStringLiteral("已生成 Ed25519 密钥对与 Lock Key"));
}

void LicensePage::generate_hmac_secret() {
    kg_hmac_edit_->setText(
        QString::fromStdString(tajimari::license::hex_encode(tajimari::random_bytes<32>())));
    kg_hmac_edit_->setCursorPosition(0);
    emit status_message(QStringLiteral("已生成随机 HMAC 密钥"));
}

void LicensePage::update_generate_mode() {
    const bool ed = gen_ed25519_radio_->isChecked();
    gen_key_lbl_->setText(ed ? QStringLiteral("私钥:") : QStringLiteral("密钥:"));
    gen_key_edit_->setPlaceholderText(
        ed ? QStringLiteral("64 位十六进制 Ed25519 私钥")
           : QStringLiteral("64 位十六进制 HMAC 密钥"));
    update_generate_cli_preview();
}

void LicensePage::update_user_data_counter() {
    const QString txt = gen_data_edit_->text().trimmed();
    if (txt.isEmpty()) {
        gen_data_count_->setText(QStringLiteral("0 / 255 B"));
        return;
    }
    std::vector<uint8_t> decoded;
    if (!tajimari::license::hex_decode(txt.toStdString(), decoded)) {
        gen_data_count_->setText(QStringLiteral("Hex 无效"));
    } else {
        gen_data_count_->setText(QStringLiteral("%1 / 255 B").arg(decoded.size()));
    }
}

void LicensePage::update_generate_cli_preview() {
    QStringList parts;
    parts << QStringLiteral("tajimari") << QStringLiteral("license")
          << QStringLiteral("generate");
    const QString key = gen_key_edit_->text().trimmed();
    parts << (gen_ed25519_radio_->isChecked() ? QStringLiteral("--private-key")
                                              : QStringLiteral("--secret"))
          << (key.isEmpty() ? QStringLiteral("<64-hex>") : shell_quote_arg(key));
    if (!gen_user_edit_->text().trimmed().isEmpty()) {
        parts << QStringLiteral("--user") << shell_quote_arg(gen_user_edit_->text().trimmed());
    }
    if (!gen_email_edit_->text().trimmed().isEmpty()) {
        parts << QStringLiteral("--email") << shell_quote_arg(gen_email_edit_->text().trimmed());
    }
    if (gen_expire_check_->isChecked()) {
        parts << QStringLiteral("--expire")
              << gen_expire_date_->date().toString(QStringLiteral("yyyyMMdd"));
    }
    if (gen_maxbuild_check_->isChecked()) {
        parts << QStringLiteral("--max-build")
              << gen_maxbuild_date_->date().toString(QStringLiteral("yyyyMMdd"));
    }
    if (!gen_hwid_edit_->text().trimmed().isEmpty()) {
        parts << QStringLiteral("--hwid") << shell_quote_arg(gen_hwid_edit_->text().trimmed());
    }
    if (gen_runtime_spin_->value() > 0) {
        parts << QStringLiteral("--running-time") << QString::number(gen_runtime_spin_->value());
    }
    if (!gen_data_edit_->text().trimmed().isEmpty()) {
        parts << QStringLiteral("--data") << shell_quote_arg(gen_data_edit_->text().trimmed());
    }
    gen_cli_preview_->setText(parts.join(QLatin1Char(' ')));
    gen_cli_preview_->setCursorPosition(0);
}

void LicensePage::generate_serial() {
    std::array<uint8_t, 32> key{};
    if (!decode_hex32(gen_key_edit_->text(), key)) {
        QMessageBox::warning(this, QStringLiteral("密钥无效"),
                             QStringLiteral("请输入 64 位十六进制私钥或密钥。"));
        return;
    }

    tajimari::license::SerialSpec spec;
    spec.user_name = gen_user_edit_->text().trimmed().toStdString();
    spec.email = gen_email_edit_->text().trimmed().toStdString();
    if (gen_expire_check_->isChecked()) spec.expire = to_license_date(gen_expire_date_->date());
    if (gen_maxbuild_check_->isChecked()) spec.max_build = to_license_date(gen_maxbuild_date_->date());
    spec.required_hwid = gen_hwid_edit_->text().trimmed().toStdString();
    spec.running_time = gen_runtime_spin_->value();

    const QString data_hex = gen_data_edit_->text().trimmed();
    if (!data_hex.isEmpty()) {
        if (!tajimari::license::hex_decode(data_hex.toStdString(), spec.user_data) ||
            spec.user_data.size() > 255) {
            QMessageBox::warning(this, QStringLiteral("用户数据无效"),
                                 QStringLiteral("须为不超过 255 字节的十六进制字符串。"));
            return;
        }
    }

    try {
        const std::string serial = gen_ed25519_radio_->isChecked()
            ? tajimari::license::create_serial_ed25519(spec, key)
            : tajimari::license::create_serial(spec, key);
        gen_output_edit_->setPlainText(QString::fromStdString(serial));
        emit status_message(QStringLiteral("已签发串号"));
    } catch (const std::exception& e) {
        QMessageBox::critical(this, QStringLiteral("签发失败"), QString::fromUtf8(e.what()));
    }
}

void LicensePage::send_serial_to_verifier() {
    const QString serial = gen_output_edit_->toPlainText().trimmed();
    if (serial.isEmpty()) return;
    ver_serial_edit_->setPlainText(serial);

    std::array<uint8_t, 32> key{};
    if (decode_hex32(gen_key_edit_->text(), key)) {
        if (gen_ed25519_radio_->isChecked()) {
            const auto pub = tajimari::ed25519::public_key_from_seed(key);
            ver_ed25519_radio_->setChecked(true);
            ver_key_edit_->setText(QString::fromStdString(tajimari::license::hex_encode(pub)));
        } else {
            ver_hmac_radio_->setChecked(true);
            ver_key_edit_->setText(gen_key_edit_->text().trimmed());
        }
        ver_key_edit_->setCursorPosition(0);
    }
    tabs_->setCurrentIndex(2);
    verify_serial();
}

void LicensePage::on_verify_serial_changed() {
    const QString s = ver_serial_edit_->toPlainText().trimmed();
    if (s.startsWith(QStringLiteral("TJE1."))) ver_ed25519_radio_->setChecked(true);
    else if (s.startsWith(QStringLiteral("TJ1."))) ver_hmac_radio_->setChecked(true);
}

void LicensePage::verify_serial() {
    const QString serial = ver_serial_edit_->toPlainText().trimmed();
    if (serial.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("缺少串号"), QStringLiteral("请先粘贴串号。"));
        return;
    }
    std::array<uint8_t, 32> key{};
    if (!decode_hex32(ver_key_edit_->text(), key)) {
        QMessageBox::warning(this, QStringLiteral("密钥无效"),
                             QStringLiteral("请输入 64 位十六进制公钥或密钥。"));
        return;
    }

    tajimari::license::SerialData out;
    const bool ok = ver_ed25519_radio_->isChecked()
        ? tajimari::license::verify_serial_ed25519(
              serial.toStdString(), key, ver_hwid_edit_->text().trimmed().toStdString(),
              to_license_date(ver_build_date_->date()), ver_elapsed_spin_->value(), out)
        : tajimari::license::verify_serial(
              serial.toStdString(), key, ver_hwid_edit_->text().trimmed().toStdString(),
              to_license_date(ver_build_date_->date()), ver_elapsed_spin_->value(), out);

    ver_status_label_->setText(serial_state_description(out.state));
    set_state_prop(ver_status_label_, ok ? QStringLiteral("ok") : QStringLiteral("err"));
    ver_status_label_->setVisible(true);

    ver_result_table_->setRowCount(0);
    add_table_kv(ver_result_table_, QStringLiteral("状态"),
                 QStringLiteral("0x%1 (%2)")
                     .arg(out.state, 0, 16)
                     .arg(serial_state_description(out.state)),
                 true);
    add_table_kv(ver_result_table_, QStringLiteral("用户名"),
                 out.user_name.empty() ? QStringLiteral("-") : QString::fromStdString(out.user_name));
    add_table_kv(ver_result_table_, QStringLiteral("邮箱"),
                 out.email.empty() ? QStringLiteral("-") : QString::fromStdString(out.email));
    add_table_kv(ver_result_table_, QStringLiteral("过期日期"), format_license_date(out.expire), true);
    add_table_kv(ver_result_table_, QStringLiteral("最大构建日"), format_license_date(out.max_build), true);
    add_table_kv(ver_result_table_, QStringLiteral("时长限制"),
                 out.running_time > 0 ? QStringLiteral("%1 分钟").arg(out.running_time)
                                      : QStringLiteral("无限制"));
    add_table_kv(ver_result_table_, QStringLiteral("绑定 HWID"),
                 out.required_hwid.empty() ? QStringLiteral("无")
                                           : QString::fromStdString(out.required_hwid),
                 true);
    if (!out.user_data.empty()) {
        QString hex = QString::fromStdString(tajimari::license::hex_encode(out.user_data));
        add_table_kv(ver_result_table_, QStringLiteral("用户数据"),
                     QStringLiteral("%1 (%2 B)").arg(hex).arg(out.user_data.size()), true);
    } else {
        add_table_kv(ver_result_table_, QStringLiteral("用户数据"), QStringLiteral("无"));
    }

    emit status_message(ok ? QStringLiteral("串号验证通过") : QStringLiteral("串号验证失败"));
}

}  // namespace tajimari::gui

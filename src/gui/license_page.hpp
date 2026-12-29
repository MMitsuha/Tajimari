#pragma once

#include <QString>
#include <QWidget>

class QCheckBox;
class QDateEdit;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QRadioButton;
class QSpinBox;
class QTabWidget;
class QTableWidget;

namespace tajimari::gui {

class LicensePage : public QWidget {
    Q_OBJECT

public:
    explicit LicensePage(QWidget* parent = nullptr);

signals:
    void apply_public_key_to_pack(const QString& hex64, const QString& lock_key_hex64);
    void apply_secret_to_pack(const QString& hex64);
    void status_message(const QString& message);

private slots:
    void copy_hwid();
    void generate_ed25519_keypair();
    void generate_hmac_secret();
    void update_generate_mode();
    void update_generate_cli_preview();
    void generate_serial();
    void send_serial_to_verifier();
    void on_verify_serial_changed();
    void verify_serial();

private:
    void build_ui();
    void update_user_data_counter();

    QString current_hwid_;
    QLineEdit* hwid_display_ = nullptr;
    QTabWidget* tabs_ = nullptr;

    // Tab 1: Keygen
    QLineEdit* kg_seed_edit_ = nullptr;
    QLineEdit* kg_priv_edit_ = nullptr;
    QLineEdit* kg_pub_edit_ = nullptr;
    QLineEdit* kg_lock_edit_ = nullptr;
    QLineEdit* kg_hmac_edit_ = nullptr;

    // Tab 2: Generate Serial
    QRadioButton* gen_ed25519_radio_ = nullptr;
    QRadioButton* gen_hmac_radio_ = nullptr;
    QLabel* gen_key_lbl_ = nullptr;
    QLineEdit* gen_key_edit_ = nullptr;
    QLineEdit* gen_user_edit_ = nullptr;
    QLineEdit* gen_email_edit_ = nullptr;
    QCheckBox* gen_expire_check_ = nullptr;
    QDateEdit* gen_expire_date_ = nullptr;
    QCheckBox* gen_maxbuild_check_ = nullptr;
    QDateEdit* gen_maxbuild_date_ = nullptr;
    QLineEdit* gen_hwid_edit_ = nullptr;
    QSpinBox* gen_runtime_spin_ = nullptr;
    QLineEdit* gen_data_edit_ = nullptr;
    QLabel* gen_data_count_ = nullptr;
    QPlainTextEdit* gen_output_edit_ = nullptr;
    QLineEdit* gen_cli_preview_ = nullptr;

    // Tab 3: Verify Serial
    QPlainTextEdit* ver_serial_edit_ = nullptr;
    QRadioButton* ver_ed25519_radio_ = nullptr;
    QRadioButton* ver_hmac_radio_ = nullptr;
    QLabel* ver_key_lbl_ = nullptr;
    QLineEdit* ver_key_edit_ = nullptr;
    QLineEdit* ver_hwid_edit_ = nullptr;
    QDateEdit* ver_build_date_ = nullptr;
    QSpinBox* ver_elapsed_spin_ = nullptr;
    QLabel* ver_status_label_ = nullptr;
    QTableWidget* ver_result_table_ = nullptr;
};

}  // namespace tajimari::gui

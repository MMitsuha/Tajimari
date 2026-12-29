#pragma once

#include <cstdint>
#include <vector>

#include <QString>
#include <QWidget>

#include "tajimari/packager.hpp"
#include "tajimari/targetvm.hpp"

class QCheckBox;
class QComboBox;
class QGroupBox;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QRadioButton;
class QSpinBox;
class QTabWidget;
class QTableWidget;
class QTableWidgetItem;

namespace tajimari::gui {

class PackPage : public QWidget {
    Q_OBJECT

public:
    explicit PackPage(QWidget* parent = nullptr);

    void load_input_file(const QString& path);
    void load_project_file(const QString& path);
    void set_license_public_key(const QString& hex64, const QString& lock_key_hex64 = QString());
    void set_license_secret(const QString& hex64);
    void set_custom_shell(const QString& path);
    QString custom_shell() const;

signals:
    void inspect_requested(const QString& path);
    void open_license_page_requested();
    void status_message(const QString& message);

private slots:
    void browse_input();
    void browse_output();
    void browse_shell();
    void browse_symbols();
    void open_project_dialog();
    void save_project_dialog();
    void reset_shell_to_detected();
    void on_input_changed(const QString& text);
    void apply_preset_standard();
    void apply_preset_hardened();
    void apply_preset_encrypt_only();
    void generate_random_seed();
    void generate_random_hmac_secret();
    void add_virtual_files();
    void remove_selected_virtual_files();
    void clear_virtual_files();
    void update_license_controls();
    void on_vm_scope_changed();
    void filter_functions(const QString& query);
    void on_function_item_changed(QTableWidgetItem* item);
    void set_visible_functions_mode(tajimari::targetvm::ProtectionMode mode);
    void update_cli_preview();
    void copy_cli_command();
    void start_pack();
    void open_test_run_dialog();

private:
    void build_ui();
    void refresh_shell_hint();
    void inspect_input_preview(const QString& path);
    void populate_functions_table();
    void update_function_selection_summary();
    tajimari::packager::PackRequest build_pack_request(bool validate, QString* error_out = nullptr) const;
    void apply_pack_request(const tajimari::packager::PackRequest& req);
    std::vector<tajimari::targetvm::FunctionRule> collect_function_rules() const;
    void show_pack_result(const tajimari::packager::PackResult& result);
    void set_busy(bool busy);

    // Input/Output/Shell/Symbols
    QLineEdit* input_edit_ = nullptr;
    QLineEdit* output_edit_ = nullptr;
    QPushButton* inspect_input_btn_ = nullptr;
    QLabel* input_meta_label_ = nullptr;

    QLineEdit* shell_edit_ = nullptr;
    QLabel* shell_hint_label_ = nullptr;
    QLineEdit* symbols_edit_ = nullptr;

    // Main page tabs (Options vs Function Selector)
    QTabWidget* main_tabs_ = nullptr;

    // Core + hardening options
    QCheckBox* target_vm_check_ = nullptr;
    QLabel* vm_scope_summary_ = nullptr;
    QPushButton* open_func_tab_btn_ = nullptr;
    QCheckBox* vm_guard_check_ = nullptr;
    QCheckBox* compress_check_ = nullptr;
    QCheckBox* anti_debug_check_ = nullptr;
    QCheckBox* anti_vm_check_ = nullptr;
    QCheckBox* memory_prot_check_ = nullptr;
    QCheckBox* import_prot_check_ = nullptr;
    QCheckBox* string_prot_check_ = nullptr;
    QCheckBox* resource_prot_check_ = nullptr;
    QCheckBox* in_place_check_ = nullptr;
    QComboBox* default_mode_combo_ = nullptr;
    QSpinBox* vm_count_spin_ = nullptr;
    QLineEdit* watermark_edit_ = nullptr;

    QCheckBox* seed_check_ = nullptr;
    QLineEdit* seed_edit_ = nullptr;
    QPushButton* random_seed_btn_ = nullptr;

    // Licensing
    QRadioButton* lic_none_radio_ = nullptr;
    QRadioButton* lic_ed25519_radio_ = nullptr;
    QRadioButton* lic_hmac_radio_ = nullptr;
    QLineEdit* lic_key_edit_ = nullptr;
    QLineEdit* lock_key_edit_ = nullptr;
    QLineEdit* revoked_edit_ = nullptr;
    QLabel* lic_key_status_ = nullptr;
    QPushButton* lic_random_secret_btn_ = nullptr;

    // Virtual files
    QTableWidget* vfiles_table_ = nullptr;

    // Function selector tab (VMProtect-style)
    QRadioButton* fn_mode_all_radio_ = nullptr;
    QRadioButton* fn_mode_selected_radio_ = nullptr;
    QLineEdit* fn_filter_edit_ = nullptr;
    QLabel* fn_count_label_ = nullptr;
    QLabel* fn_warn_label_ = nullptr;
    QTableWidget* fn_table_ = nullptr;
    std::vector<tajimari::targetvm::FunctionInfo> discovered_functions_;
    bool updating_fn_table_ = false;

    // CLI & actions
    QLineEdit* cli_preview_edit_ = nullptr;
    QProgressBar* progress_bar_ = nullptr;
    QLabel* progress_label_ = nullptr;
    QPushButton* pack_btn_ = nullptr;

    // Result summary
    QGroupBox* result_group_ = nullptr;
    QLabel* result_summary_ = nullptr;
    QLabel* result_warnings_ = nullptr;

    QString last_output_path_;
    QString detected_shell_path_;
    bool output_manually_edited_ = false;
    bool busy_ = false;
};

}  // namespace tajimari::gui

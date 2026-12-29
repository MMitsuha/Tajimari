#pragma once

#include <optional>
#include <vector>

#include <QString>
#include <QWidget>

#include "gui/theme.hpp"
#include "tajimari/vm.hpp"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTableWidget;

namespace tajimari::gui {

class VmasmHighlighter;

class VmPage : public QWidget {
    Q_OBJECT

public:
    explicit VmPage(QWidget* parent = nullptr);

    void set_theme(ThemeMode mode);
    void load_script_file(const QString& path);
    void load_blob_file(const QString& path);
    void load_program(const tajimari::vm::Program& program, const QString& source_label);

signals:
    void status_message(const QString& message);

private slots:
    void on_template_selected(int index);
    void open_script_dialog();
    void save_script_dialog();
    void assemble_current_script();
    void open_blob_dialog();
    void save_blob_dialog();
    void filter_disassembly(const QString& query);
    void on_data_mode_changed(int index);
    void browse_data_file();
    void update_inline_data_fnv_hint();
    void apply_fnv_to_r5();
    void add_register_row();
    void remove_register_row();
    void run_current_program();

private:
    void build_ui();
    void populate_program_view(const tajimari::vm::Program& program,
                               const QString& label,
                               size_t blob_bytes);

    // Assembler
    QComboBox* template_combo_ = nullptr;
    QPlainTextEdit* editor_ = nullptr;
    VmasmHighlighter* highlighter_ = nullptr;
    QCheckBox* seed_check_ = nullptr;
    QLineEdit* seed_edit_ = nullptr;
    QPushButton* save_blob_btn_ = nullptr;

    // Disassembler
    QLabel* program_meta_lbl_ = nullptr;
    QLineEdit* disasm_filter_ = nullptr;
    QTableWidget* disasm_table_ = nullptr;

    // Runner
    QComboBox* data_mode_combo_ = nullptr;
    QLineEdit* data_file_edit_ = nullptr;
    QPushButton* data_file_browse_ = nullptr;
    QLineEdit* data_text_edit_ = nullptr;
    QLabel* data_fnv_hint_ = nullptr;
    QPushButton* data_fill_r5_btn_ = nullptr;
    QTableWidget* regs_table_ = nullptr;
    QLineEdit* limit_edit_ = nullptr;
    QPushButton* run_btn_ = nullptr;
    QLabel* run_result_lbl_ = nullptr;
    QTableWidget* final_regs_table_ = nullptr;

    std::optional<tajimari::vm::Program> current_program_;
    std::vector<uint8_t> current_blob_;
    bool running_ = false;
};

}  // namespace tajimari::gui

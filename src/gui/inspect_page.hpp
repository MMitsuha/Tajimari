#pragma once

#include <optional>

#include <QString>
#include <QWidget>

#include "tajimari/packager.hpp"

class QGroupBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTabWidget;
class QTableWidget;

namespace tajimari::gui {

class ArchiveMapWidget;

class InspectPage : public QWidget {
    Q_OBJECT

public:
    explicit InspectPage(QWidget* parent = nullptr);

    void inspect_file(const QString& path);

signals:
    void disassemble_program_requested(const tajimari::vm::Program& program,
                                       const QString& source_label);
    void status_message(const QString& message);

private slots:
    void browse_file();
    void browse_symbols();
    void scan_watermark_now();
    void reload_current();
    void filter_sections(const QString& query);
    void filter_functions(const QString& query);
    void on_function_selected();
    void filter_imports(const QString& query);
    void filter_exports(const QString& query);
    void export_selected_virtual_file();
    void open_target_vm_in_studio();

private:
    void build_ui();
    void render_result(const QString& path, const tajimari::packager::InspectResult& result);
    static void apply_table_filter(QTableWidget* table, const QString& query);

    QLineEdit* path_edit_ = nullptr;
    QPushButton* reload_btn_ = nullptr;
    QPushButton* watermark_btn_ = nullptr;
    QString current_symbols_path_;

    QGroupBox* summary_group_ = nullptr;
    QLabel* summary_line1_ = nullptr;
    QLabel* summary_flags_ = nullptr;
    ArchiveMapWidget* archive_map_ = nullptr;

    QTabWidget* detail_tabs_ = nullptr;
    QTableWidget* overview_table_ = nullptr;

    QLineEdit* sections_filter_ = nullptr;
    QTableWidget* sections_table_ = nullptr;

    QLineEdit* functions_filter_ = nullptr;
    QTableWidget* functions_table_ = nullptr;
    QPlainTextEdit* fn_disasm_preview_ = nullptr;
    std::vector<uint8_t> current_payload_bytes_;

    QLineEdit* imports_filter_ = nullptr;
    QLabel* imports_meta_lbl_ = nullptr;
    QTableWidget* imports_table_ = nullptr;

    QLineEdit* exports_filter_ = nullptr;
    QTableWidget* exports_table_ = nullptr;

    QTableWidget* vfiles_table_ = nullptr;
    QPushButton* export_vfile_btn_ = nullptr;

    QLabel* tvm_summary_lbl_ = nullptr;
    QPushButton* tvm_disasm_btn_ = nullptr;
    QTableWidget* tvm_table_ = nullptr;

    QString current_path_;
    std::optional<tajimari::packager::InspectResult> current_result_;
};

}  // namespace tajimari::gui

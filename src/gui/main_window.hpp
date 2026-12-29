#pragma once

#include <QMainWindow>
#include <QString>

#include "gui/theme.hpp"

class QButtonGroup;
class QPushButton;
class QStackedWidget;

namespace tajimari::gui {

class InspectPage;
class LicensePage;
class PackPage;
class VmPage;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

    void open_initial_file(const QString& path);

protected:
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dropEvent(QDropEvent* event) override;

private slots:
    void switch_page(int index);
    void toggle_theme();
    void show_status(const QString& message);

private:
    void build_ui();
    void apply_theme(ThemeMode mode);
    void load_settings();
    void save_settings();

    ThemeMode theme_ = ThemeMode::Dark;

    QButtonGroup* nav_group_ = nullptr;
    QPushButton* theme_btn_ = nullptr;
    QStackedWidget* pages_ = nullptr;

    PackPage* pack_page_ = nullptr;
    InspectPage* inspect_page_ = nullptr;
    LicensePage* license_page_ = nullptr;
    VmPage* vm_page_ = nullptr;
};

}  // namespace tajimari::gui

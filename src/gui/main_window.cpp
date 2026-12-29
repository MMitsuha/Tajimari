#include "gui/main_window.hpp"

#include <QApplication>
#include <QButtonGroup>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QMimeData>
#include <QPushButton>
#include <QSettings>
#include <QStackedWidget>
#include <QStatusBar>
#include <QUrl>
#include <QVBoxLayout>

#include "gui/inspect_page.hpp"
#include "gui/license_page.hpp"
#include "gui/pack_page.hpp"
#include "gui/vm_page.hpp"
#include "tajimari/archive.hpp"
#include "tajimari/platform.hpp"

namespace tajimari::gui {

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle(QStringLiteral("Tajimari"));
    setWindowIcon(create_app_icon());
    setMinimumSize(940, 600);
    resize(1120, 720);
    setAcceptDrops(true);

    build_ui();
    load_settings();
    apply_theme(theme_);
}

MainWindow::~MainWindow() {
    save_settings();
}

void MainWindow::build_ui() {
    auto* central = new QWidget(this);
    auto* root = new QHBoxLayout(central);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);

    // Compact left navigation sidebar
    auto* sidebar = new QFrame(central);
    sidebar->setObjectName(QStringLiteral("sidebar"));
    sidebar->setFixedWidth(148);

    auto* sb_lay = new QVBoxLayout(sidebar);
    sb_lay->setContentsMargins(8, 10, 8, 10);
    sb_lay->setSpacing(4);

    auto* brand_row = new QHBoxLayout();
    brand_row->setContentsMargins(4, 2, 4, 6);
    brand_row->setSpacing(7);
    auto* logo_lbl = new QLabel(sidebar);
    logo_lbl->setPixmap(render_app_icon(22, devicePixelRatioF()));
    logo_lbl->setFixedSize(22, 22);
    auto* brand_title = new QLabel(QStringLiteral("Tajimari"), sidebar);
    brand_title->setProperty("role", "brandTitle");
    brand_row->addWidget(logo_lbl);
    brand_row->addWidget(brand_title, 1);
    sb_lay->addLayout(brand_row);

    nav_group_ = new QButtonGroup(this);
    nav_group_->setExclusive(true);

    auto add_nav = [&](int index, const QString& label) {
        auto* btn = new QPushButton(label, sidebar);
        btn->setProperty("role", "nav");
        btn->setCheckable(true);
        nav_group_->addButton(btn, index);
        sb_lay->addWidget(btn);
        return btn;
    };

    auto* nav_pack = add_nav(0, QStringLiteral("打包保护"));
    add_nav(1, QStringLiteral("镜像分析"));
    add_nav(2, QStringLiteral("许可管理"));
    add_nav(3, QStringLiteral("TJVM 调试"));
    nav_pack->setChecked(true);

    sb_lay->addStretch();

    theme_btn_ = new QPushButton(QStringLiteral("浅色主题"), sidebar);
    sb_lay->addWidget(theme_btn_);

    // Pages
    pages_ = new QStackedWidget(central);
    pack_page_ = new PackPage(pages_);
    inspect_page_ = new InspectPage(pages_);
    license_page_ = new LicensePage(pages_);
    vm_page_ = new VmPage(pages_);

    pages_->addWidget(pack_page_);
    pages_->addWidget(inspect_page_);
    pages_->addWidget(license_page_);
    pages_->addWidget(vm_page_);

    root->addWidget(sidebar);
    root->addWidget(pages_, 1);
    setCentralWidget(central);

    statusBar()->showMessage(QStringLiteral("就绪"));

    connect(nav_group_, &QButtonGroup::idClicked, this, &MainWindow::switch_page);
    connect(theme_btn_, &QPushButton::clicked, this, &MainWindow::toggle_theme);

    connect(pack_page_, &PackPage::status_message, this, &MainWindow::show_status);
    connect(inspect_page_, &InspectPage::status_message, this, &MainWindow::show_status);
    connect(license_page_, &LicensePage::status_message, this, &MainWindow::show_status);
    connect(vm_page_, &VmPage::status_message, this, &MainWindow::show_status);

    connect(pack_page_, &PackPage::inspect_requested, this, [this](const QString& path) {
        switch_page(1);
        inspect_page_->inspect_file(path);
    });
    connect(pack_page_, &PackPage::open_license_page_requested, this, [this]() {
        switch_page(2);
    });
    connect(license_page_, &LicensePage::apply_public_key_to_pack, this,
            [this](const QString& hex64, const QString& lock_key_hex64) {
                pack_page_->set_license_public_key(hex64, lock_key_hex64);
                switch_page(0);
                show_status(QStringLiteral("已应用 Ed25519 公钥与 Lock Key"));
            });
    connect(license_page_, &LicensePage::apply_secret_to_pack, this,
            [this](const QString& hex64) {
                pack_page_->set_license_secret(hex64);
                switch_page(0);
                show_status(QStringLiteral("已应用 HMAC 密钥"));
            });
    connect(inspect_page_, &InspectPage::disassemble_program_requested, this,
            [this](const tajimari::vm::Program& prog, const QString& label) {
                vm_page_->load_program(prog, label);
                switch_page(3);
            });
}

void MainWindow::switch_page(int index) {
    if (index < 0 || index >= pages_->count()) return;
    pages_->setCurrentIndex(index);
    if (auto* btn = nav_group_->button(index)) btn->setChecked(true);
}

void MainWindow::toggle_theme() {
    apply_theme(theme_ == ThemeMode::Dark ? ThemeMode::Light : ThemeMode::Dark);
}

void MainWindow::apply_theme(ThemeMode mode) {
    theme_ = mode;
    TajimariStyle::set_active_theme(mode);
    qApp->setStyleSheet(stylesheet_for(mode));
    vm_page_->set_theme(mode);
    theme_btn_->setText(mode == ThemeMode::Dark ? QStringLiteral("浅色主题")
                                                : QStringLiteral("深色主题"));
}

void MainWindow::show_status(const QString& message) {
    statusBar()->showMessage(message, 5000);
}

void MainWindow::open_initial_file(const QString& path) {
    const QFileInfo fi(path);
    if (!fi.exists() || !fi.isFile()) return;

    const QString ext = fi.suffix().toLower();
    if (ext == QStringLiteral("tjproj")) {
        switch_page(0);
        pack_page_->load_project_file(fi.absoluteFilePath());
        return;
    }
    if (ext == QStringLiteral("vmasm") || ext == QStringLiteral("asm")) {
        switch_page(3);
        vm_page_->load_script_file(fi.absoluteFilePath());
        return;
    }
    if (ext == QStringLiteral("tvm") || ext == QStringLiteral("tjvm")) {
        switch_page(3);
        vm_page_->load_blob_file(fi.absoluteFilePath());
        return;
    }

    try {
        const auto bytes = tajimari::platform::read_file(fi.absoluteFilePath().toStdString());
        if (tajimari::pack::parse_footer(bytes).has_value()) {
            switch_page(1);
            inspect_page_->inspect_file(fi.absoluteFilePath());
            return;
        }
    } catch (...) {
    }
    switch_page(0);
    pack_page_->load_input_file(fi.absoluteFilePath());
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event) {
    if (event->mimeData()->hasUrls()) {
        for (const QUrl& url : event->mimeData()->urls()) {
            if (url.isLocalFile()) {
                event->acceptProposedAction();
                return;
            }
        }
    }
}

void MainWindow::dropEvent(QDropEvent* event) {
    if (!event->mimeData()->hasUrls()) return;
    for (const QUrl& url : event->mimeData()->urls()) {
        if (!url.isLocalFile()) continue;
        const QString path = url.toLocalFile();
        const QFileInfo fi(path);
        if (!fi.isFile()) continue;

        const QString ext = fi.suffix().toLower();
        if (ext == QStringLiteral("tjproj")) {
            switch_page(0);
            pack_page_->load_project_file(path);
        } else if (ext == QStringLiteral("vmasm") || ext == QStringLiteral("asm")) {
            switch_page(3);
            vm_page_->load_script_file(path);
        } else if (ext == QStringLiteral("tvm") || ext == QStringLiteral("tjvm")) {
            switch_page(3);
            vm_page_->load_blob_file(path);
        } else if (pages_->currentIndex() == 1) {
            inspect_page_->inspect_file(path);
        } else {
            switch_page(0);
            pack_page_->load_input_file(path);
        }
        event->acceptProposedAction();
        return;
    }
}

void MainWindow::load_settings() {
    QSettings settings(QStringLiteral("Tajimari"), QStringLiteral("TajimariGUI"));
    const QString saved_theme = settings.value(QStringLiteral("theme"), QStringLiteral("dark")).toString();
    theme_ = (saved_theme == QStringLiteral("light")) ? ThemeMode::Light : ThemeMode::Dark;

    const QByteArray geom = settings.value(QStringLiteral("geometry")).toByteArray();
    if (!geom.isEmpty()) restoreGeometry(geom);

    const QString saved_shell = settings.value(QStringLiteral("custom_shell")).toString();
    if (!saved_shell.isEmpty() && QFileInfo::exists(saved_shell)) {
        pack_page_->set_custom_shell(saved_shell);
    }
}

void MainWindow::save_settings() {
    QSettings settings(QStringLiteral("Tajimari"), QStringLiteral("TajimariGUI"));
    settings.setValue(QStringLiteral("theme"),
                      theme_ == ThemeMode::Dark ? QStringLiteral("dark")
                                                : QStringLiteral("light"));
    settings.setValue(QStringLiteral("geometry"), saveGeometry());
    settings.setValue(QStringLiteral("custom_shell"), pack_page_->custom_shell());
}

}  // namespace tajimari::gui

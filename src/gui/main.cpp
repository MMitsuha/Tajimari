#include <QApplication>

#include "gui/main_window.hpp"
#include "gui/theme.hpp"

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("Tajimari"));
    app.setOrganizationName(QStringLiteral("Tajimari"));
    app.setWindowIcon(tajimari::gui::create_app_icon());

    app.setStyle(new tajimari::gui::TajimariStyle(tajimari::gui::ThemeMode::Dark));

    tajimari::gui::MainWindow window;
    window.show();

    const QStringList args = app.arguments();
    if (args.size() > 1 && !args[1].startsWith(QLatin1Char('-'))) {
        window.open_initial_file(args[1]);
    }

    return app.exec();
}

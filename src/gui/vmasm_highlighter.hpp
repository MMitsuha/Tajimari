#pragma once

#include <QRegularExpression>
#include <QSyntaxHighlighter>
#include <QTextCharFormat>
#include <QVector>

#include "gui/theme.hpp"

namespace tajimari::gui {

class VmasmHighlighter : public QSyntaxHighlighter {
    Q_OBJECT

public:
    explicit VmasmHighlighter(QTextDocument* parent = nullptr);
    void set_theme(ThemeMode mode);

protected:
    void highlightBlock(const QString& text) override;

private:
    struct Rule {
        QRegularExpression pattern;
        QTextCharFormat format;
    };

    void rebuild_rules(ThemeMode mode);

    QVector<Rule> rules_;
};

}  // namespace tajimari::gui

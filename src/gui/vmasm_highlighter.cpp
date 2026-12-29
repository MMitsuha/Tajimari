#include "gui/vmasm_highlighter.hpp"

namespace tajimari::gui {

VmasmHighlighter::VmasmHighlighter(QTextDocument* parent)
    : QSyntaxHighlighter(parent) {
    rebuild_rules(ThemeMode::Dark);
}

void VmasmHighlighter::set_theme(ThemeMode mode) {
    rebuild_rules(mode);
    rehighlight();
}

void VmasmHighlighter::rebuild_rules(ThemeMode mode) {
    rules_.clear();
    const bool dark = (mode == ThemeMode::Dark);

    QTextCharFormat mnemonic_fmt;
    mnemonic_fmt.setForeground(QColor(dark ? "#60A5FA" : "#1D4ED8"));
    mnemonic_fmt.setFontWeight(QFont::Bold);

    QTextCharFormat branch_fmt;
    branch_fmt.setForeground(QColor(dark ? "#C084FC" : "#7E22CE"));
    branch_fmt.setFontWeight(QFont::Bold);

    QTextCharFormat reg_fmt;
    reg_fmt.setForeground(QColor(dark ? "#4ADE80" : "#15803D"));

    QTextCharFormat number_fmt;
    number_fmt.setForeground(QColor(dark ? "#FBBF24" : "#B45309"));

    QTextCharFormat label_fmt;
    label_fmt.setForeground(QColor(dark ? "#F472B6" : "#BE185D"));
    label_fmt.setFontWeight(QFont::Bold);

    QTextCharFormat comment_fmt;
    comment_fmt.setForeground(QColor(dark ? "#6E7681" : "#7B8494"));
    comment_fmt.setFontItalic(true);

    // Core mnemonics & DSL sugar
    rules_.push_back({
        QRegularExpression(
            QStringLiteral("\\b(mov|push|pop|pushflags|popflags|nop|trap|extop|"
                           "load8|load16|load32|load64|store8|store16|store32|store64|"
                           "add|sub|xor|and|or|nor|nand|shl|shr|sar|rol|ror|mul|div|"
                           "udiv32|udiv64|sdiv32|sdiv64|cmp|cmp8|cmp16|cmp32|"
                           "(addf|subf|adcf|sbbf|andf|incf|decf|shlf|shrf|sarf|rolf|rorf)(8|16|32|64)|"
                           "(mulextu|mulexts|divextu|divexts)(8|16|32|64))\\b"),
            QRegularExpression::CaseInsensitiveOption),
        mnemonic_fmt});

    // Control flow & native calls
    rules_.push_back({
        QRegularExpression(
            QStringLiteral("\\b(jmp|je|jne|jlt|jgt|jle|jge|jslt|jsle|jsgt|jsge|"
                           "jcs|jcc|jhi|jls|jmi|jpl|jvs|jvc|call|callnative|callnativereg|ret)\\b"),
            QRegularExpression::CaseInsensitiveOption),
        branch_fmt});

    // Registers r0..r255
    rules_.push_back({QRegularExpression(QStringLiteral("\\br([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\\b"),
                                         QRegularExpression::CaseInsensitiveOption),
                      reg_fmt});

    // Hex and decimal immediates
    rules_.push_back({QRegularExpression(QStringLiteral("\\b(0x[0-9a-fA-F]+|[0-9]+)\\b")),
                      number_fmt});

    // Labels at start of line
    rules_.push_back({QRegularExpression(QStringLiteral("^\\s*[A-Za-z_][A-Za-z0-9_]*:")),
                      label_fmt});

    // Comments (# ...)
    rules_.push_back({QRegularExpression(QStringLiteral("#[^\n]*")), comment_fmt});
}

void VmasmHighlighter::highlightBlock(const QString& text) {
    for (const Rule& rule : rules_) {
        QRegularExpressionMatchIterator it = rule.pattern.globalMatch(text);
        while (it.hasNext()) {
            const QRegularExpressionMatch match = it.next();
            setFormat(match.capturedStart(), match.capturedLength(), rule.format);
        }
    }
}

}  // namespace tajimari::gui

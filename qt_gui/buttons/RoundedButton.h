#ifndef INDIGO_LOGIN_BUTTON_H
#define INDIGO_LOGIN_BUTTON_H
#include <QPushButton>

#define DEFAULT_RADIUS 6

class RoundedButton : public QPushButton {
    Q_OBJECT
public:
    using QPushButton::QPushButton;
    explicit RoundedButton(
        QColor c_text, QColor c_background,
        QColor highlightText, QColor highlightBackground,
        QColor pressedText, QColor pressedBackground,
        int radius = DEFAULT_RADIUS, QString str = "", QWidget *parent = nullptr);
    explicit RoundedButton(
        QColor c_text, QColor c_background,
        QColor highlightText, QColor highlightBackground,
        int radius = DEFAULT_RADIUS, QString str = "", QWidget *parent = nullptr);
    explicit RoundedButton(QColor c_text, QColor c_background, int radius = DEFAULT_RADIUS, QString str = "", QWidget *parent = nullptr);

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    int m_radius;
    QColor m_textColor;
    QColor m_backgroundColor;
    QColor m_highlightedTextColor;
    QColor m_highlightedBackgroundColor;
    QColor m_pressedTextColor;
    QColor m_pressedBackgroundColor;
};

#endif // INDIGO_LOGIN_BUTTON_H

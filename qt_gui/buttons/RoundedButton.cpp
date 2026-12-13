#include "RoundedButton.h"
#include <QPainter>
#include <QPainterPath>
#include <QFontMetrics>

RoundedButton::RoundedButton(
        QColor c_text, QColor c_background,
        QColor highlightText, QColor highlightBackground,
        QColor pressedText, QColor pressedBackground, int radius, QString str, QWidget *parent) :QPushButton(str,parent)
{
    this->m_textColor = c_text;
    this->m_backgroundColor = c_background;
    this->m_highlightedTextColor = highlightText;
    this->m_highlightedBackgroundColor = highlightBackground;
    this->m_pressedTextColor = pressedText;
    this->m_pressedBackgroundColor = pressedBackground;
    this->m_radius = radius;
}

RoundedButton::RoundedButton(
        QColor c_text, QColor c_background,
        QColor highlightText, QColor highlightBackground,
        int radius, QString str, QWidget *parent) :QPushButton(str,parent)
{
    this->m_textColor = c_text;
    this->m_backgroundColor = c_background;
    this->m_highlightedTextColor = highlightText;
    this->m_highlightedBackgroundColor = highlightBackground;
    this->m_pressedTextColor = highlightText;
    this->m_pressedBackgroundColor = highlightBackground;
    this->m_radius = radius;
}

RoundedButton::RoundedButton(QColor c_text, QColor c_background, int radius, QString str, QWidget *parent) :QPushButton(str,parent)
{
    this->m_textColor = c_text;
    this->m_backgroundColor = c_background;
    this->m_highlightedTextColor = c_text;
    this->m_highlightedBackgroundColor = c_background;
    this->m_pressedTextColor = c_text;
    this->m_pressedBackgroundColor = c_background;
    this->m_radius = radius;
}

void RoundedButton::paintEvent(QPaintEvent *event)
{
    QColor fg = this->m_textColor;
    QColor bg = this->m_backgroundColor;

    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    if (!isEnabled() || isDown()) {
        fg = this->m_pressedTextColor;
        bg = this->m_pressedBackgroundColor;
    }
    else if (underMouse()) {
        fg = this->m_highlightedTextColor;
        bg = this->m_highlightedBackgroundColor;
    }

    p.setPen(Qt::NoPen);
    p.setBrush(bg);
    p.drawRoundedRect((QRectF(rect())), m_radius, m_radius);

    p.setPen(fg);
    p.drawText(rect(), Qt::AlignCenter, text());
}
#include "GenericLabel.h"


GenericLabel::GenericLabel(int size,const char *font,QColor color,const QString &text, QWidget *parent) : QLabel(text, parent)
{
    editFont(font);
    editColor(color);
    editSize(size);
    this->m_isResizable = false;
}
void GenericLabel::editFont(const char *font)
{
    QFont font_ = this->font();
    font_.setFamily(font);
    this->setFont(font_);
}
void GenericLabel::editSize(int size)
{
    QFont font_ = this->font();
    font_.setPointSize(size);
    this->setFont(font_);
}
void GenericLabel::editColor(QColor color)
{
    QPalette palette;
    palette = this->palette();
    palette.setColor(QPalette::WindowText,color);
    this->setPalette(palette);
}

void GenericLabel::editWeight(QFont::Weight weight)
{
    QFont font_ = this->font();
    font_.setWeight(weight);
    this->setFont(font_);
}
void GenericLabel::makeBold()
{
    QFont font_ = this->font();
    font_.setBold(true);
    this->setFont(font_);
}
void GenericLabel::unmakeBold()
{
    QFont font_ = this->font();
    font_.setBold(false);
    this->setFont(font_);
}
void GenericLabel::makeItalic()
{
    QFont font_ = this->font();
    font_.setItalic(true);
    this->setFont(font_);
}
void GenericLabel::unmakeItalic()
{
    QFont font_ = this->font();
    font_.setItalic(false);
    this->setFont(font_);
}

void GenericLabel::makeResizable()
{
    this->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
    this->m_isResizable = true;
}
void GenericLabel::unmakeResizable()
{
    this->m_isResizable = false;
}

void GenericLabel::resizeEvent(QResizeEvent *event)
{
    QFont font_;
    QSizeF size;
    QRectF area;
    qreal scale;

    QLabel::resizeEvent(event);
    if (this->m_isResizable == false) return;
    if (this->text().isEmpty()) return;

    font_ = this->font();

    font_.setPointSizeF(100);
    size = QFontMetricsF(font_).boundingRect(QRectF(),Qt::AlignHCenter,this->text()).size();
    area = contentsRect();
    scale = qMin(area.width() / size.width(), area.height() / size.height());

    font_.setPointSizeF(qMax(1.0,100*scale*0.9));
    setFont(font_);
}
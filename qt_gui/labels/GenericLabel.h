#ifndef INDIGO_GENERICLABEL_H
#define INDIGO_GENERICLABEL_H
#include <QLabel>
class GenericLabel : public QLabel {
    public:
    GenericLabel(int size,const char *font, QColor color,const QString &text, QWidget *parent = nullptr);

    void editFont(const char *font);
    void editSize(int size);
    void editColor(QColor color);
    void editWeight(QFont::Weight weight);
    void makeBold();
    void makeItalic();
    void unmakeBold();
    void unmakeItalic();
    void makeResizable();
    void unmakeResizable();
protected:
    void resizeEvent(QResizeEvent *event) override;
private:
    bool m_isResizable;

    void resizeText();

};

#endif // INDIGO_GENERICLABEL_H

#ifndef INDIGO_MAININTERFACE_H
#define INDIGO_MAININTERFACE_H

#include <QWidget>
#include <QGridLayout>
#include <QStackedWidget>
#include <indigo_api.h>

class MainInterface : public QWidget {
    Q_OBJECT
public:
    explicit MainInterface(QWidget *parent = nullptr);

private:
    QGridLayout *m_layout;
    QStackedWidget *m_mainViewStack;

};

#endif // INDIGO_MAININTERFACE_H

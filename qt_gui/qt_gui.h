#ifndef QT_GUI_H
#define QT_GUI_H

#include "qt_gui_global.h"
#include <QApplication>
#include <QWidget>

class QT_GUI_EXPORT Qt_gui {
public:
    Qt_gui(int argc, char *argv[]);
    ~Qt_gui();
private:
    QApplication *app;
};

#endif // QT_GUI_H

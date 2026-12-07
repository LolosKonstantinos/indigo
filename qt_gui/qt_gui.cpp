#include "qt_gui.h"
#include <QApplication>
#include <QWidget>

Qt_gui::Qt_gui(int argc, char ** argv)
{
    app = new QApplication(argc, argv);

}
Qt_gui::~Qt_gui()
{
    delete app;
}

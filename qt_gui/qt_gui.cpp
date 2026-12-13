#include "qt_gui.h"
#include <QApplication>
#include <QWidget>

Qt_gui::Qt_gui(int argc, char ** argv)
{
    this->app = new QApplication(argc, argv);
    this->mainView = new MainView();
}
Qt_gui::~Qt_gui()
{
    delete this->mainView;
    delete this->app;
}

int Qt_gui::run()
{
    return QApplication::exec();
}

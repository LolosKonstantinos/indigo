#ifndef INDIGO_MAINVIEW_H
#define INDIGO_MAINVIEW_H

#include <MainInterface.h>

#include <VerifyWindow.h>
#include <CreateUserWindow.h>
#include <SettingsWindow.h>
#include <QWidget>

class MainView : QWidget{
    Q_OBJECT
public:
    MainView(bool onlyVerify = false, QWidget *parent = nullptr);

private:
    VerifyWindow *m_verifyWindow;
    MainInterface *m_interface;
    bool onlyVerify;
};

#endif // INDIGO_MAINVIEW_H

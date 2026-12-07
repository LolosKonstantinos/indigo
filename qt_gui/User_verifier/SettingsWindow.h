//
// Created by constantin on 12/5/26.
//

#ifndef INDIGO_SETTINGSWINDOW_H
#define INDIGO_SETTINGSWINDOW_H
#include <QWidget>
#include <QLabel>

class SettingsWindow : public QWidget{
    Q_OBJECT
    public:
    explicit SettingsWindow(QWidget *parent = nullptr);
    int run();


    private:
    QLabel *m_messageLabel;
};

#endif // INDIGO_SETTINGSWINDOW_H

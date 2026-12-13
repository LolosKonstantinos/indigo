//
// Created by constantin on 12/5/26.
//

#ifndef INDIGO_SETTINGSWINDOW_H
#define INDIGO_SETTINGSWINDOW_H
#include <QWidget>
#include <QLabel>
#include <QVBoxLayout>

class SettingsWindow : public QWidget{
    Q_OBJECT
    public:
    explicit SettingsWindow(QWidget *parent = nullptr);
    int run();
private slots:
    void onSettingCreation();
signals:
    void settingsCreated();

private:
    QLabel *m_messageLabel;
    QVBoxLayout *m_layout;
};

#endif // INDIGO_SETTINGSWINDOW_H

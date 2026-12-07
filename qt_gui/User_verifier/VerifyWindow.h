#ifndef INDIGO_VERIFYWINDOW_H
#define INDIGO_VERIFYWINDOW_H

#include <QWidget>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QGridLayout>
#include <RoundedButton.h>


class VerifyWindow : public QWidget {
    Q_OBJECT
public:
    explicit VerifyWindow(QWidget *parent = nullptr);
    void *get_master_key();
private slots:
    void onPasswordSubmit();
signals:
    void masterKeyCreated();
    void passwordValidationFailed();

private:
    QGridLayout *m_gridLayout;
    QLineEdit *m_pswEdit;
    RoundedButton *m_loginButton;
    QLabel *m_errorLabel;
    QLabel *m_welcomeLabel;
    QLabel *m_promptLabel;

    void *master_key;

    int validatePassword();
};
#endif // INDIGO_VERIFYWINDOW_H

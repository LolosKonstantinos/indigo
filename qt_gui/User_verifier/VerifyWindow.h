#ifndef INDIGO_VERIFYWINDOW_H
#define INDIGO_VERIFYWINDOW_H

#include <QWidget>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QGridLayout>
#include <RoundedButton.h>
#include <GenericLabel.h>


class VerifyWindow : public QWidget {
    Q_OBJECT
public:
    explicit VerifyWindow(void **masterKey,QWidget *parent = nullptr);
private slots:
    void onPasswordSubmit();
signals:
    void masterKeyCreated();
    void passwordValidationFailed();
    void resetUserPassword();
    void createOneTimeKeys();

private:
    QGridLayout *m_gridLayout;
    QLineEdit *m_pswEdit;
    RoundedButton *m_loginButton;
    RoundedButton *m_forgotPasswordButton;
    RoundedButton *m_tempSessionButton;
    GenericLabel *m_errorLabel;
    GenericLabel *m_welcomeLabel;

    void **master_key;

    int validatePassword();
};
#endif // INDIGO_VERIFYWINDOW_H

#ifndef INDIGO_CREATEUSERWINDOW_H
#define INDIGO_CREATEUSERWINDOW_H

#include <QWidget>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QGridLayout>
#include <RoundedButton.h>
#include <indigo_types.h>

class CreateUserWindow : public QWidget{
    Q_OBJECT
public:
    explicit CreateUserWindow(QWidget *parent = nullptr);

private slots:
    void onCredentialSubmit();
    void enteredPasswordOnce();
    void enteredUsername();

signals:
    void passwordNotValid();
    void usernameNotEntered();
    void passwordCreationFailed();
    void createdUser();

private:
    QGridLayout *m_gridLayout;
    QLineEdit *m_pswEdit1;
    QLineEdit *m_pswEdit2;
    QLineEdit *m_usernameEdit;
    RoundedButton *m_submitButton;
    QLabel *m_errorLabel;
    QLabel *m_welcomeLabel;
};

#endif // INDIGO_CREATEUSERWINDOW_H

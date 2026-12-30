#ifndef INDIGO_TOPBAR_H
#define INDIGO_TOPBAR_H

#include <QWidget>
#include <QHBoxLayout>
#include <RoundedButton.h>

class TopBar : public QWidget {
    Q_OBJECT
public:
    explicit TopBar(QWidget *parent = nullptr);

private slots:
    void onFriendsButtonClick();
    void onTransfersButtonClick();
    void onOnlineButtonClick();

signals:
    void friendsButtonClicked();
    void onlineButtonClicked();
    void transfersButtonClicked();

private:
    QHBoxLayout *m_layout;
    RoundedButton *m_friendsButton;
    RoundedButton *m_onlineButton;
    RoundedButton *m_transfersButton;
};

#endif // INDIGO_TOPBAR_H

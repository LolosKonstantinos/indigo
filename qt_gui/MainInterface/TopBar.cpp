#include "TopBar.h"
#include "indigo_types.h"


TopBar::TopBar(QWidget *parent) : QWidget(parent)
{
    m_friendsButton = new RoundedButton(
    indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE),
    indigo_color_to_QColor(INDIGO_COLOR_CHARCOAL),
    indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE),
    indigo_color_to_QColor(INDIGO_COLOR_CHARCOAL_LIGHTER),
        4,"Friends",this);

    m_onlineButton = new RoundedButton(
        indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE),
        indigo_color_to_QColor(INDIGO_COLOR_CHARCOAL),
        indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE),
        indigo_color_to_QColor(INDIGO_COLOR_CHARCOAL_LIGHTER),
        4,"Online",this);

    m_transfersButton = new RoundedButton(
        indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE),
        indigo_color_to_QColor(INDIGO_COLOR_CHARCOAL),
        indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE),
        indigo_color_to_QColor(INDIGO_COLOR_CHARCOAL_LIGHTER),
        4,"Transfers",this);

    m_layout = new QHBoxLayout(this);
    this->setLayout(m_layout);

    m_layout->addSpacing(6);
    m_layout->addWidget(m_friendsButton);
    m_layout->addWidget(m_onlineButton);
    m_layout->addWidget(m_transfersButton);
    m_layout->addStretch();

    connect(m_friendsButton, &QPushButton::clicked, this, &TopBar::onOnlineButtonClick);
    connect(m_onlineButton, &QPushButton::clicked, this, &TopBar::onOnlineButtonClick);
    connect(m_transfersButton, &QPushButton::clicked, this, &TopBar::onTransfersButtonClick);
}

void TopBar::onFriendsButtonClick()
{
    emit friendsButtonClicked();
}

void TopBar::onOnlineButtonClick()
{
    emit onlineButtonClicked();
}

void TopBar::onTransfersButtonClick()
{
    emit transfersButtonClicked();
}
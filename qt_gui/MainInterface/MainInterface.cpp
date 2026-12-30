#include "MainInterface.h"
#include <indigo_api.h>

#include "FriendsView.h"
#include "OnlineView.h"
#include "TransfersView.h"

MainInterface::MainInterface(QWidget *parent) : QWidget(parent)
{
    setWindowTitle("Indigo");

    m_layout = new QGridLayout(this);
    m_mainViewStack = new QStackedWidget(this);

    m_mainViewStack->addWidget(new FriendsView(this));
    m_mainViewStack->addWidget(new OnlineView(this));
    m_mainViewStack->addWidget(new TransfersView(this));

}
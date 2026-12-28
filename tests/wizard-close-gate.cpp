#include "../windows/wizard_close_gate.h"
using namespace wizard_close_gate;
static_assert(skip_allowed(true,false,false,false));
static_assert(!skip_allowed(true,true,false,false));
static_assert(!skip_allowed(true,false,true,false));
static_assert(!skip_allowed(false,false,false,false));
static_assert(!skip_allowed(true,false,false,true));
static_assert(cancel_action(true,false,false,false,false,false)==CancelAction::Close);
static_assert(cancel_action(true,true,false,false,false,true)==CancelAction::Refuse);
static_assert(cancel_action(true,false,true,false,false,true)==CancelAction::StopConnection);
static_assert(cancel_action(true,false,true,false,true,true)==CancelAction::Refuse);
static_assert(cancel_action(true,false,true,false,false,false)==CancelAction::Refuse);
static_assert(cancel_action(false,false,false,false,false,true)==CancelAction::Refuse);
static_assert(cancel_action(true,false,false,true,false,true)==CancelAction::Refuse);
static_assert(cancel_action(true,true,true,false,false,true)==CancelAction::Refuse);
static_assert(confirmed_cancel_stop(true,true,true,true,true,true));
static_assert(!confirmed_cancel_stop(false,true,true,true,true,true));
static_assert(!confirmed_cancel_stop(true,false,true,true,true,true));
static_assert(!confirmed_cancel_stop(true,true,false,true,true,true));
static_assert(!confirmed_cancel_stop(true,true,true,false,true,true));
static_assert(!confirmed_cancel_stop(true,true,true,true,false,true));
static_assert(!confirmed_cancel_stop(true,true,true,true,true,false));
int main(){}
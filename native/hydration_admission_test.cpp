#include "hydration_admission.h"

// Standalone pure executable; no Cloud Filter, OS callback, registration,
// account, file, network, or process-control dependencies.
int main() {
    HydrationAdmission gate;
    if(gate.reject_new())return 1;
    const bool admitted_before_close=!gate.reject_new();
    gate.begin_close();
    if(!gate.reject_new()||!admitted_before_close)return 2;
    // An ordinary resume observation must not reopen a closing connection.
    gate.set_pause_reject(false);
    if(!gate.reject_new())return 3;
    // Failure to detach explicitly preserves prior running policy.
    gate.failed_close(false);
    if(gate.reject_new())return 4;
    gate.set_pause_reject(true);
    gate.begin_close(); gate.failed_close(false);
    if(!gate.reject_new())return 5;
    gate.set_pause_reject(false);
    if(gate.reject_new())return 6;
    // Terminal failure keeps new fetches rejected while context remains valid.
    gate.begin_close();gate.failed_close(true);gate.set_pause_reject(false);
    if(!gate.reject_new())return 7;
    HydrationAdmission reconnected;
    if(reconnected.reject_new())return 8;
    reconnected.set_pause_reject(true);
    if(!reconnected.reject_new())return 9;
    return 0;
}
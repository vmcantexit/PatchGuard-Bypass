# PatchGuard-Bypass

Tested on W10 22H2 19045


## How it works

PatchGuard relies on localized KTIMER DPC routines queued in the Processor Control Block (KPRCB). By isolating these routines and hijacking the underlying execution pointers, we can silence the integrity checks before they fire. 


bypasser operates at DISPATCH_LEVEL, looping through all active processors (KeQueryActiveProcessors), resolving the KPRCB offsets, and performing a blind swap (_InterlockedExchange64) of the DPC DeferredRoutine to a dummy function. The timers still run, but the payload is dead.

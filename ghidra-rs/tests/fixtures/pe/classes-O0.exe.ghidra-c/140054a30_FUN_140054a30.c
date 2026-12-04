
void FUN_140054a30(uint param_1)

{
  if (DAT_140073500 != 2) {
    if (DAT_140073500 == 0) {
      LOCK();
      DAT_140073500 = 1;
      UNLOCK();
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_140073510);
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_140073538);
      FUN_140004d00();
      DAT_140073500 = 2;
    }
    while (DAT_140073500 == 1) {
      Sleep(1);
    }
    if (DAT_140073500 != 2) {
      return;
    }
  }
                    /* WARNING: Could not recover jumptable at 0x000140054ad1. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  EnterCriticalSection((LPCRITICAL_SECTION)(&DAT_140073510 + (ulonglong)param_1 * 0x28));
  return;
}


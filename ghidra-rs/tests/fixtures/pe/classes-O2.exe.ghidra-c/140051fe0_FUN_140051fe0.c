
void FUN_140051fe0(uint param_1)

{
  if (DAT_140070500 != 2) {
    if (DAT_140070500 == 0) {
      LOCK();
      DAT_140070500 = 1;
      UNLOCK();
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_140070510);
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_140070538);
      FUN_1400022f0();
      DAT_140070500 = 2;
    }
    while (DAT_140070500 == 1) {
      Sleep(1);
    }
    if (DAT_140070500 != 2) {
      return;
    }
  }
                    /* WARNING: Could not recover jumptable at 0x000140052081. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  EnterCriticalSection((LPCRITICAL_SECTION)(&DAT_140070510 + (ulonglong)param_1 * 0x28));
  return;
}


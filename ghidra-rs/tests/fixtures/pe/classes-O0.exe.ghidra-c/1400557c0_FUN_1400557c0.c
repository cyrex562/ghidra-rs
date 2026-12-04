
void FUN_1400557c0(void)

{
  int iVar1;
  
  iVar1 = DAT_140073500;
  LOCK();
  DAT_140073500 = 3;
  UNLOCK();
  if (iVar1 == 2) {
    DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_140073510);
                    /* WARNING: Could not recover jumptable at 0x0001400557fb. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_140073538);
    return;
  }
  return;
}


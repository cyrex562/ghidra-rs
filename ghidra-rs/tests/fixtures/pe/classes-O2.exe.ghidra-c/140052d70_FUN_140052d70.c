
void FUN_140052d70(void)

{
  int iVar1;
  
  iVar1 = DAT_140070500;
  LOCK();
  DAT_140070500 = 3;
  UNLOCK();
  if (iVar1 == 2) {
    DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_140070510);
                    /* WARNING: Could not recover jumptable at 0x000140052dab. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_140070538);
    return;
  }
  return;
}


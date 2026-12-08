
undefined4 FUN_00404a80(void)

{
  bool bVar1;
  undefined3 extraout_var;
  void *pvVar2;
  
  bVar1 = ___scrt_is_ucrt_dll_in_use();
  if (CONCAT31(extraout_var,bVar1) != 0) {
    pvVar2 = (void *)0x0;
    LOCK();
    if (DAT_004081bc == (void *)0x0) {
      DAT_004081bc = StackBase;
    }
    else {
      pvVar2 = DAT_004081bc;
    }
    UNLOCK();
    while (pvVar2 != (void *)0x0) {
      if (StackBase == pvVar2) {
        return CONCAT31((int3)((uint)pvVar2 >> 8),1);
      }
      pvVar2 = (void *)0x0;
      LOCK();
      if (DAT_004081bc == (void *)0x0) {
        DAT_004081bc = StackBase;
      }
      else {
        pvVar2 = DAT_004081bc;
      }
      UNLOCK();
    }
  }
  return 0;
}


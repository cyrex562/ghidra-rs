
undefined4 FUN_004014b0(void)

{
  bool bVar1;
  undefined3 extraout_var;
  void *pvVar2;
  
  bVar1 = ___scrt_is_ucrt_dll_in_use();
  if (CONCAT31(extraout_var,bVar1) != 0) {
    pvVar2 = (void *)0x0;
    LOCK();
    if (DAT_004030a4 == (void *)0x0) {
      DAT_004030a4 = StackBase;
    }
    else {
      pvVar2 = DAT_004030a4;
    }
    UNLOCK();
    while (pvVar2 != (void *)0x0) {
      if (StackBase == pvVar2) {
        return CONCAT31((int3)((uint)pvVar2 >> 8),1);
      }
      pvVar2 = (void *)0x0;
      LOCK();
      if (DAT_004030a4 == (void *)0x0) {
        DAT_004030a4 = StackBase;
      }
      else {
        pvVar2 = DAT_004030a4;
      }
      UNLOCK();
    }
  }
  return 0;
}


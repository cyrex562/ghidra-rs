
ulonglong FUN_140003870(void)

{
  bool bVar1;
  undefined7 extraout_var;
  void *pvVar2;
  
  bVar1 = FUN_1400040a0();
  pvVar2 = (void *)CONCAT71(extraout_var,bVar1);
  if ((int)pvVar2 != 0) {
    pvVar2 = (void *)0x0;
    LOCK();
    bVar1 = DAT_1400072b0 == (void *)0x0;
    if (bVar1) {
      DAT_1400072b0 = StackBase;
    }
    else {
      pvVar2 = DAT_1400072b0;
    }
    UNLOCK();
    while (!bVar1) {
      if (StackBase == pvVar2) {
        return CONCAT71((int7)((ulonglong)pvVar2 >> 8),1);
      }
      pvVar2 = (void *)0x0;
      LOCK();
      bVar1 = DAT_1400072b0 == (void *)0x0;
      if (bVar1) {
        DAT_1400072b0 = StackBase;
      }
      else {
        pvVar2 = DAT_1400072b0;
      }
      UNLOCK();
    }
  }
  return (ulonglong)pvVar2 & 0xffffffffffffff00;
}


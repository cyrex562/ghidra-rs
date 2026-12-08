
ulonglong FUN_140002960(void)

{
  bool bVar1;
  undefined7 extraout_var;
  void *pvVar2;
  
  bVar1 = FUN_140003190();
  pvVar2 = (void *)CONCAT71(extraout_var,bVar1);
  if ((int)pvVar2 != 0) {
    pvVar2 = (void *)0x0;
    LOCK();
    bVar1 = DAT_140006230 == (void *)0x0;
    if (bVar1) {
      DAT_140006230 = StackBase;
    }
    else {
      pvVar2 = DAT_140006230;
    }
    UNLOCK();
    while (!bVar1) {
      if (StackBase == pvVar2) {
        return CONCAT71((int7)((ulonglong)pvVar2 >> 8),1);
      }
      pvVar2 = (void *)0x0;
      LOCK();
      bVar1 = DAT_140006230 == (void *)0x0;
      if (bVar1) {
        DAT_140006230 = StackBase;
      }
      else {
        pvVar2 = DAT_140006230;
      }
      UNLOCK();
    }
  }
  return (ulonglong)pvVar2 & 0xffffffffffffff00;
}


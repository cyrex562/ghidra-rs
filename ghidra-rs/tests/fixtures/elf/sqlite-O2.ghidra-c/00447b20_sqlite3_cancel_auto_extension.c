
undefined8 sqlite3_cancel_auto_extension(long param_1)

{
  uint uVar1;
  long *plVar2;
  
  if (0 < (int)sqlite3Autoext) {
    uVar1 = sqlite3Autoext - 1;
    plVar2 = (long *)(DAT_004db548 + -8 + (ulong)sqlite3Autoext * 8);
    do {
      if (*plVar2 == param_1) {
        sqlite3Autoext = uVar1;
        *plVar2 = *(long *)(DAT_004db548 + (ulong)uVar1 * 8);
        return 1;
      }
      plVar2 = plVar2 + -1;
    } while (plVar2 != (long *)(DAT_004db548 + -0x10 + (ulong)sqlite3Autoext * 8 + (ulong)uVar1 * -8
                               ));
  }
  return 0;
}


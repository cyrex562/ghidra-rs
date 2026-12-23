
undefined8 sqlite3_auto_extension(long param_1)

{
  uint uVar1;
  int iVar2;
  undefined8 uVar3;
  long *plVar4;
  long *plVar5;
  ulong uVar6;
  
  uVar3 = sqlite3_initialize();
  plVar4 = sqlite3Autoext_1;
  uVar1 = sqlite3Autoext_0;
  if ((int)uVar3 == 0) {
    uVar6 = (ulong)sqlite3Autoext_0;
    if (sqlite3Autoext_0 != 0) {
      plVar5 = sqlite3Autoext_1;
      do {
        if (*plVar5 == param_1) {
          if ((int)uVar6 != 0) {
            return 0;
          }
          break;
        }
        uVar6 = uVar6 - 1;
        plVar5 = plVar5 + 1;
      } while (uVar6 != 0);
    }
    iVar2 = sqlite3_initialize();
    if ((iVar2 == 0) &&
       (plVar4 = (long *)sqlite3Realloc(plVar4,(ulong)(uVar1 + 1) << 3), plVar4 != (long *)0x0)) {
      uVar3 = 0;
      sqlite3Autoext_1 = plVar4;
      plVar4[sqlite3Autoext_0] = param_1;
      sqlite3Autoext_0 = sqlite3Autoext_0 + 1;
    }
    else {
      uVar3 = 7;
    }
  }
  return uVar3;
}



undefined8 sqlite3_cancel_auto_extension(long param_1)

{
  long *plVar1;
  ulong uVar2;
  int iVar3;
  
  uVar2 = (ulong)sqlite3Autoext_0;
  plVar1 = (long *)(sqlite3Autoext_1 + uVar2 * 8);
  do {
    iVar3 = (int)uVar2;
    uVar2 = (ulong)(iVar3 - 1);
    if (iVar3 < 1) {
      return 0;
    }
    plVar1 = plVar1 + -1;
  } while (*plVar1 != param_1);
  sqlite3Autoext_0 = sqlite3Autoext_0 - 1;
  *plVar1 = *(long *)(sqlite3Autoext_1 + (ulong)sqlite3Autoext_0 * 8);
  return 1;
}


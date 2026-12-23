
undefined8 memjrnlClose(long param_1)

{
  long *plVar1;
  int iVar2;
  long lVar3;
  
  plVar1 = (long *)*(long *)(param_1 + 0x10);
  while (plVar1 != (long *)0x0) {
    lVar3 = *plVar1;
    if (sqlite3Config != 0) {
      iVar2 = (*DAT_01118580)(plVar1);
      sqlite3Stat = sqlite3Stat - iVar2;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(plVar1);
    plVar1 = (long *)lVar3;
  }
  return 0;
}



long * memdbFromDbSchema(long param_1,long param_2)

{
  long *plVar1;
  long *plVar2;
  int iVar3;
  long lVar4;
  
  if (param_2 == 0) {
    lVar4 = 0;
  }
  else {
    iVar3 = sqlite3FindDbName();
    lVar4 = (long)iVar3 << 5;
    if (iVar3 < 0) {
      return (long *)0x0;
    }
  }
  plVar1 = *(long **)(*(long *)(param_1 + 0x20) + 8 + lVar4);
  if (plVar1 != (long *)0x0) {
    plVar2 = (long *)plVar1[1];
    plVar2[1] = *plVar1;
    plVar1 = *(long **)(*plVar2 + 0x48);
    if (((undefined1 *)*plVar1 == memdb_io_methods) && (*(long *)(plVar1[1] + 0x40) == 0)) {
      return plVar1;
    }
  }
  return (long *)0x0;
}


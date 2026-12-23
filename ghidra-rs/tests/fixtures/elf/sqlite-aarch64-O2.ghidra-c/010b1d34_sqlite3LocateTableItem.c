
void sqlite3LocateTableItem(long *param_1,undefined8 param_2,long *param_3)

{
  long *plVar1;
  long lVar2;
  long lVar3;
  
  if (*param_3 == 0) {
    plVar1 = param_3 + 1;
  }
  else {
    lVar2 = -0x100000000;
    plVar1 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
    do {
      lVar3 = *plVar1;
      lVar2 = lVar2 + 0x100000000;
      plVar1 = plVar1 + 4;
    } while (lVar3 != *param_3);
    plVar1 = (long *)(*(long *)(*param_1 + 0x20) + (lVar2 >> 0x1b));
  }
  sqlite3LocateTable(param_1,param_2,param_3[2],*plVar1);
  return;
}



void last_valueInvFunc(long param_1)

{
  long *plVar1;
  long lVar2;
  long *plVar3;
  
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    plVar3 = (long *)createAggContext(param_1,0x10);
  }
  else {
    plVar3 = *(long **)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if (plVar3 != (long *)0x0) {
    plVar1 = plVar3 + 1;
    *(int *)plVar1 = (int)*plVar1 + -1;
    if ((int)*plVar1 == 0) {
      lVar2 = *plVar3;
      if (lVar2 != 0) {
        if (((*(byte *)(lVar2 + 9) & 0x24) != 0) || (*(int *)(lVar2 + 0x20) != 0)) {
          vdbeMemClear(lVar2);
        }
        sqlite3DbFreeNN(*(undefined8 *)(lVar2 + 0x28));
      }
      *plVar3 = 0;
    }
  }
  return;
}


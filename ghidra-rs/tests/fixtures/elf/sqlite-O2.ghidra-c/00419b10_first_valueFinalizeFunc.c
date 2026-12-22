
void first_valueFinalizeFunc(undefined8 *param_1)

{
  long lVar1;
  long lVar2;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    lVar2 = createAggContext(param_1,0x10);
  }
  else {
    lVar2 = *(long *)(param_1[2] + 0x10);
  }
  if ((lVar2 != 0) && (*(long *)(lVar2 + 8) != 0)) {
    sqlite3VdbeMemCopy(*param_1);
    lVar1 = *(long *)(lVar2 + 8);
    if (lVar1 != 0) {
      if (((*(byte *)(lVar1 + 9) & 0x24) != 0) || (*(int *)(lVar1 + 0x20) != 0)) {
        vdbeMemClear(lVar1);
      }
      sqlite3DbFreeNN(*(undefined8 *)(lVar1 + 0x28));
    }
    *(undefined8 *)(lVar2 + 8) = 0;
  }
  return;
}


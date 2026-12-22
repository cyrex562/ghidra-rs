
void minMaxFinalize(undefined8 *param_1)

{
  long lVar1;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    lVar1 = createAggContext(param_1,0);
  }
  else {
    lVar1 = *(long *)(param_1[2] + 0x10);
  }
  if (lVar1 != 0) {
    if (*(short *)(lVar1 + 8) != 0) {
      sqlite3VdbeMemCopy(*param_1,lVar1);
      if ((*(byte *)(lVar1 + 9) & 0x24) != 0) {
        vdbeMemClear(lVar1);
        return;
      }
    }
    if (*(int *)(lVar1 + 0x20) != 0) {
      vdbeMemClear(lVar1);
      return;
    }
  }
  return;
}


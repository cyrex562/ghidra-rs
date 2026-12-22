
void minMaxValue(undefined8 *param_1)

{
  long lVar1;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    lVar1 = createAggContext(param_1,0);
    if ((lVar1 == 0) || (*(short *)(lVar1 + 8) == 0)) {
      return;
    }
    sqlite3VdbeMemCopy(*param_1,lVar1);
    return;
  }
  lVar1 = *(long *)(param_1[2] + 0x10);
  if ((lVar1 == 0) || (*(short *)(lVar1 + 8) == 0)) {
    return;
  }
  sqlite3VdbeMemCopy(*param_1);
  return;
}


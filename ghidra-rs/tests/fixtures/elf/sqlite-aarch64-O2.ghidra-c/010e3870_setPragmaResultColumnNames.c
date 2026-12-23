
void setPragmaResultColumnNames(long *param_1,undefined8 *param_2)

{
  byte bVar1;
  ulong uVar2;
  undefined **ppuVar3;
  long lVar4;
  
  bVar1 = *(byte *)((long)param_2 + 0xb);
  uVar2 = (ulong)bVar1;
  if (bVar1 < 2) {
    bVar1 = 1;
  }
  sqlite3VdbeSetNumCols(param_1,bVar1);
  if (uVar2 == 0) {
    if (*(char *)(*param_1 + 99) == '\0') {
      sqlite3VdbeMemSetStr(param_1[0x14],*param_2,0xffffffffffffffff,1,0);
      return;
    }
  }
  else {
    lVar4 = 0;
    ppuVar3 = &pragCName + *(byte *)((long)param_2 + 10);
    do {
      if (*(char *)(*param_1 + 99) == '\0') {
        sqlite3VdbeMemSetStr(param_1[0x14] + lVar4,*ppuVar3,0xffffffffffffffff,1,0);
      }
      lVar4 = lVar4 + 0x38;
      ppuVar3 = ppuVar3 + 1;
    } while (uVar2 * 0x38 != lVar4);
  }
  return;
}


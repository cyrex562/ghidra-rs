
void setPragmaResultColumnNames(long *param_1,undefined8 *param_2)

{
  byte bVar1;
  long lVar2;
  undefined **ppuVar3;
  ulong uVar4;
  
  bVar1 = *(byte *)((long)param_2 + 0xb);
  uVar4 = 1;
  if (bVar1 != 0) {
    uVar4 = (ulong)bVar1;
  }
  sqlite3VdbeSetNumCols(param_1,uVar4);
  if (bVar1 == 0) {
    if (*(char *)(*param_1 + 99) == '\0') {
      sqlite3VdbeMemSetStr(param_1[0x14],*param_2,0xffffffffffffffff,1,0);
      return;
    }
  }
  else {
    lVar2 = 0;
    ppuVar3 = &pragCName + *(byte *)((long)param_2 + 10);
    do {
      if (*(char *)(*param_1 + 99) == '\0') {
        sqlite3VdbeMemSetStr(param_1[0x14] + lVar2,*ppuVar3,0xffffffffffffffff,1,0);
      }
      lVar2 = lVar2 + 0x38;
      ppuVar3 = ppuVar3 + 1;
    } while ((ulong)bVar1 * 0x38 != lVar2);
  }
  return;
}



int sqlite3TableColumnToStorage_part_0(long param_1,short param_2)

{
  byte *pbVar1;
  long lVar2;
  int iVar3;
  ulong uVar4;
  
  lVar2 = *(long *)(param_1 + 8);
  if (param_2 < 1) {
    iVar3 = 0;
    uVar4 = 0;
  }
  else {
    uVar4 = (ulong)(uint)(int)param_2;
    pbVar1 = (byte *)(lVar2 + 0xe);
    iVar3 = 0;
    do {
      if ((*pbVar1 & 0x20) == 0) {
        iVar3 = iVar3 + 1;
      }
      pbVar1 = pbVar1 + 0x10;
    } while ((byte *)(lVar2 + 0x1e + (ulong)((int)param_2 - 1) * 0x10) != pbVar1);
    lVar2 = lVar2 + (long)param_2 * 0x10;
  }
  if ((*(byte *)(lVar2 + 0xe) & 0x20) != 0) {
    iVar3 = (int)CONCAT62((int6)(uVar4 >> 0x10),(short)uVar4 + *(short *)(param_1 + 0x38)) - iVar3;
  }
  return iVar3;
}


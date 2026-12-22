
void sqlite3VdbeSetNumCols(undefined8 *param_1,int param_2)

{
  undefined8 uVar1;
  uint uVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  
  uVar1 = *param_1;
  if ((*(ushort *)(param_1 + 0x19) != 0) && (param_1[0x14] != 0)) {
    releaseMemArray_part_0(param_1[0x14],(uint)*(ushort *)(param_1 + 0x19) * 2);
    if (param_1[0x14] != 0) {
      sqlite3DbFreeNN(uVar1);
    }
  }
  *(short *)(param_1 + 0x19) = (short)param_2;
  uVar2 = param_2 * 2;
  lVar3 = sqlite3DbMallocRawNN(uVar1,(long)(int)uVar2 * 0x38);
  param_1[0x14] = lVar3;
  if ((lVar3 != 0) && (0 < (int)uVar2)) {
    lVar4 = lVar3;
    do {
      *(undefined8 *)(lVar4 + 0x28) = uVar1;
      lVar5 = lVar4 + 0x38;
      *(undefined2 *)(lVar4 + 8) = 1;
      *(undefined4 *)(lVar4 + 0x20) = 0;
      lVar4 = lVar5;
    } while (lVar5 != (ulong)uVar2 * 0x38 + lVar3);
  }
  return;
}


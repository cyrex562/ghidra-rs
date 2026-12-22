
void minmaxFunc(undefined8 *param_1,uint param_2,long *param_3)

{
  undefined8 uVar1;
  uint uVar2;
  long lVar3;
  ulong uVar4;
  int iVar5;
  
  lVar3 = *param_3;
  if (aType_70[*(ushort *)(lVar3 + 8) & 0x3f] == '\x05') {
    return;
  }
  if (1 < (int)param_2) {
    uVar4 = 1;
    lVar3 = *(long *)(param_1[1] + 8);
    iVar5 = 0;
    uVar1 = *(undefined8 *)
             (*(long *)(param_1[3] + 0x90) + ((long)*(int *)(param_1 + 4) * 3 + -3) * 8 + 0x10);
    do {
      if (aType_70[*(ushort *)(param_3[uVar4] + 8) & 0x3f] == '\x05') {
        return;
      }
      uVar2 = sqlite3MemCompare(param_3[iVar5],param_3[uVar4],uVar1);
      if (-1 < (int)(uVar2 ^ -(uint)(lVar3 != 0))) {
        iVar5 = (int)uVar4;
      }
      uVar4 = uVar4 + 1;
    } while (uVar4 != param_2);
    lVar3 = param_3[iVar5];
  }
  sqlite3VdbeMemCopy(*param_1,lVar3);
  return;
}


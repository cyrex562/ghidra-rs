
ulong sqlite3VdbeLoadString(long *param_1,uint param_2,undefined8 param_3)

{
  uint uVar1;
  long lVar2;
  int iVar3;
  ulong uVar4;
  long lVar5;
  
  uVar1 = *(uint *)(param_1 + 0x13);
  uVar4 = (ulong)uVar1;
  if ((int)uVar1 < *(int *)((long)param_1 + 0x9c)) {
    *(uint *)(param_1 + 0x13) = uVar1 + 1;
    lVar5 = (long)(int)uVar1;
    lVar2 = param_1[0x12];
    *(undefined4 *)(lVar2 + 0xc + lVar5 * 0x18) = 0;
    *(undefined8 *)(lVar2 + 0x10 + lVar5 * 0x18) = 0;
    *(undefined4 *)(lVar2 + lVar5 * 0x18) = 0x74;
    *(ulong *)(lVar2 + 4 + lVar5 * 0x18) = (ulong)param_2 << 0x20;
  }
  else {
    uVar4 = growOp3(param_1,0x74,0,param_2,0);
  }
  if (*(char *)(*param_1 + 99) == '\0') {
    iVar3 = (int)uVar4;
    if (iVar3 < 0) {
      iVar3 = (int)param_1[0x13] + -1;
    }
    vdbeChangeP4Full(param_1,param_1[0x12] + (long)iVar3 * 0x18,param_3,0);
    uVar4 = uVar4 & 0xffffffff;
  }
  return uVar4;
}


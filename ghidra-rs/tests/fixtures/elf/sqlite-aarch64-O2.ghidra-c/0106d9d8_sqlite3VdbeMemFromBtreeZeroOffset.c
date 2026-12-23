
undefined8 sqlite3VdbeMemFromBtreeZeroOffset(long param_1,uint param_2,long param_3)

{
  int iVar1;
  ushort uVar2;
  uint uVar3;
  undefined8 uVar4;
  uint uVar5;
  
  uVar4 = *(undefined8 *)(param_1 + 0x38);
  uVar2 = *(ushort *)(param_1 + 0x44);
  iVar1 = *(int *)(*(long *)(param_1 + 0x88) + 0x58);
  *(undefined8 *)(param_3 + 0x10) = uVar4;
  uVar3 = iVar1 - (int)uVar4;
  uVar5 = uVar3 & ((int)uVar3 >> 0x1f ^ 0xffffffffU);
  if ((int)(uint)uVar2 <= (int)uVar3) {
    uVar5 = (uint)uVar2;
  }
  if (uVar5 < param_2) {
    uVar4 = sqlite3VdbeMemFromBtree(param_1,0);
    return uVar4;
  }
  *(uint *)(param_3 + 0xc) = param_2;
  *(undefined2 *)(param_3 + 8) = 0x1010;
  return 0;
}


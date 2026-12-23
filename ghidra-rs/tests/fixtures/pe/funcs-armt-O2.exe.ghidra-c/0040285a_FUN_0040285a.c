
void FUN_0040285a(byte *param_1,uint param_2,byte param_3)

{
  uint uVar1;
  int *piVar2;
  int iVar3;
  
  if (0x20 < param_2) {
    iVar3 = (uint)param_3 * 0x1010101;
    *(int *)(param_1 + 0xc) = iVar3;
    *(int *)(param_1 + 8) = iVar3;
    *(int *)(param_1 + 4) = iVar3;
    *(int *)param_1 = iVar3;
    uVar1 = (uint)(param_1 + (param_2 - (int)((uint)param_1 & 0xfffffff0)) + -0x11) >> 4;
    piVar2 = (int *)((uint)param_1 & 0xfffffff0);
    do {
      piVar2[4] = iVar3;
      piVar2[5] = iVar3;
      uVar1 = uVar1 - 1;
      piVar2[6] = iVar3;
      piVar2[7] = iVar3;
      piVar2 = piVar2 + 4;
    } while (uVar1 != 0);
    iVar3 = (uint)param_3 * 0x1010101;
    *(int *)(param_1 + (param_2 - 4)) = iVar3;
    *(int *)(param_1 + (param_2 - 8)) = iVar3;
    *(int *)(param_1 + (param_2 - 0xc)) = iVar3;
    *(int *)(param_1 + (param_2 - 0x10)) = iVar3;
    return;
  }
  if (param_2 != 0) {
    if (4 < param_2) {
      iVar3 = (uint)param_3 * 0x1010101;
      if (param_2 < 9) {
        *(int *)param_1 = iVar3;
        *(int *)(param_1 + (param_2 - 4)) = iVar3;
        return;
      }
      if (param_2 < 0x11) {
        *(int *)(param_1 + 4) = iVar3;
        *(int *)param_1 = iVar3;
        *(int *)(param_1 + (param_2 - 4)) = iVar3;
        *(int *)(param_1 + (param_2 - 8)) = iVar3;
        return;
      }
      *(int *)(param_1 + 0xc) = iVar3;
      *(int *)(param_1 + 8) = iVar3;
      *(int *)(param_1 + 4) = iVar3;
      *(int *)param_1 = iVar3;
      *(int *)(param_1 + (param_2 - 4)) = iVar3;
      *(int *)(param_1 + (param_2 - 8)) = iVar3;
      *(int *)(param_1 + (param_2 - 0xc)) = iVar3;
      *(int *)(param_1 + (param_2 - 0x10)) = iVar3;
      return;
    }
    if (param_2 < 3) {
      *param_1 = param_3;
      param_1[param_2 - 1] = param_3;
      return;
    }
    *(ushort *)param_1 = CONCAT11(param_3,param_3);
    *(ushort *)(param_1 + (param_2 - 2)) = CONCAT11(param_3,param_3);
  }
  return;
}


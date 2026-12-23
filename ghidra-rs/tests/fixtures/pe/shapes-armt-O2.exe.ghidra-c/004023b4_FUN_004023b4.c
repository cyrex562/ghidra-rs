
void FUN_004023b4(byte *param_1,byte param_2,uint param_3)

{
  uint uVar1;
  int *piVar2;
  int iVar3;
  
  if (param_3 < 0x21) {
    if (param_3 != 0) {
      if (param_3 < 5) {
        if (param_3 < 3) {
          *param_1 = param_2;
          param_1[param_3 - 1] = param_2;
          return;
        }
        *(ushort *)param_1 = CONCAT11(param_2,param_2);
        *(ushort *)(param_1 + (param_3 - 2)) = CONCAT11(param_2,param_2);
        return;
      }
      iVar3 = (uint)param_2 * 0x1010101;
      if (param_3 < 9) {
        *(int *)param_1 = iVar3;
        *(int *)(param_1 + (param_3 - 4)) = iVar3;
        return;
      }
      if (param_3 < 0x11) {
        *(int *)(param_1 + 4) = iVar3;
        *(int *)param_1 = iVar3;
        *(int *)(param_1 + (param_3 - 4)) = iVar3;
        *(int *)(param_1 + (param_3 - 8)) = iVar3;
        return;
      }
      *(int *)(param_1 + 0xc) = iVar3;
      *(int *)(param_1 + 8) = iVar3;
      *(int *)(param_1 + 4) = iVar3;
      *(int *)param_1 = iVar3;
      *(int *)(param_1 + (param_3 - 4)) = iVar3;
      *(int *)(param_1 + (param_3 - 8)) = iVar3;
      *(int *)(param_1 + (param_3 - 0xc)) = iVar3;
      *(int *)(param_1 + (param_3 - 0x10)) = iVar3;
      return;
    }
  }
  else {
    iVar3 = (uint)param_2 * 0x1010101;
    *(int *)(param_1 + 0xc) = iVar3;
    uVar1 = (uint)(param_1 + (param_3 - (int)((uint)param_1 & 0xfffffff0)) + -0x11) >> 4;
    *(int *)(param_1 + 8) = iVar3;
    *(int *)(param_1 + 4) = iVar3;
    *(int *)param_1 = iVar3;
    piVar2 = (int *)((uint)param_1 & 0xfffffff0);
    do {
      piVar2[4] = iVar3;
      piVar2[5] = iVar3;
      uVar1 = uVar1 - 1;
      piVar2[6] = iVar3;
      piVar2[7] = iVar3;
      piVar2 = piVar2 + 4;
    } while (uVar1 != 0);
    iVar3 = (uint)param_2 * 0x1010101;
    *(int *)(param_1 + (param_3 - 4)) = iVar3;
    *(int *)(param_1 + (param_3 - 8)) = iVar3;
    *(int *)(param_1 + (param_3 - 0xc)) = iVar3;
    *(int *)(param_1 + (param_3 - 0x10)) = iVar3;
  }
  return;
}


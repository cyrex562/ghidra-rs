
void FUN_100028c2(byte *param_1,byte param_2,uint param_3,uint param_4)

{
  code *pcVar1;
  uint uVar2;
  int *piVar3;
  int iVar4;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)software_udf(0xfe,0x10002998);
    (*pcVar1)();
  }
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
      iVar4 = (uint)param_2 * 0x1010101;
      if (param_3 < 9) {
        *(int *)param_1 = iVar4;
        *(int *)(param_1 + (param_3 - 4)) = iVar4;
        return;
      }
      if (param_3 < 0x11) {
        *(int *)(param_1 + 4) = iVar4;
        *(int *)param_1 = iVar4;
        *(int *)(param_1 + (param_3 - 4)) = iVar4;
        *(int *)(param_1 + (param_3 - 8)) = iVar4;
        return;
      }
      *(int *)(param_1 + 0xc) = iVar4;
      *(int *)(param_1 + 8) = iVar4;
      *(int *)(param_1 + 4) = iVar4;
      *(int *)param_1 = iVar4;
      *(int *)(param_1 + (param_3 - 4)) = iVar4;
      *(int *)(param_1 + (param_3 - 8)) = iVar4;
      *(int *)(param_1 + (param_3 - 0xc)) = iVar4;
      *(int *)(param_1 + (param_3 - 0x10)) = iVar4;
      return;
    }
  }
  else {
    iVar4 = (uint)param_2 * 0x1010101;
    *(int *)(param_1 + 0xc) = iVar4;
    uVar2 = (uint)(param_1 + (param_3 - (int)((uint)param_1 & 0xfffffff0)) + -0x11) >> 4;
    *(int *)(param_1 + 8) = iVar4;
    *(int *)(param_1 + 4) = iVar4;
    *(int *)param_1 = iVar4;
    piVar3 = (int *)((uint)param_1 & 0xfffffff0);
    do {
      piVar3[4] = iVar4;
      piVar3[5] = iVar4;
      uVar2 = uVar2 - 1;
      piVar3[6] = iVar4;
      piVar3[7] = iVar4;
      piVar3 = piVar3 + 4;
    } while (uVar2 != 0);
    iVar4 = (uint)param_2 * 0x1010101;
    *(int *)(param_1 + (param_3 - 4)) = iVar4;
    *(int *)(param_1 + (param_3 - 8)) = iVar4;
    *(int *)(param_1 + (param_3 - 0xc)) = iVar4;
    *(int *)(param_1 + (param_3 - 0x10)) = iVar4;
  }
  return;
}


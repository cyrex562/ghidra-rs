
uchar * __cdecl __memset_chk(uchar *param_1,int param_2,uint param_3,uint param_4)

{
  code *pcVar1;
  uchar uVar2;
  ushort uVar3;
  int iVar4;
  undefined1 (*pauVar5) [16];
  uint uVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  uVar2 = (uchar)param_2;
  if (param_3 < 0x21) {
    if (param_3 == 0) {
      return param_1;
    }
    if (param_3 < 5) {
      if (param_3 < 3) {
        *param_1 = uVar2;
        param_1[param_3 - 1] = uVar2;
        return param_1;
      }
      uVar3 = (ushort)(param_2 << 8) | (ushort)param_2 & 0xff;
      *(ushort *)param_1 = uVar3;
      *(ushort *)(param_1 + (param_3 - 2)) = uVar3;
      return param_1;
    }
    iVar4 = (param_2 & 0xffU) * 0x1010101;
    if (param_3 < 9) {
      *(int *)param_1 = iVar4;
      *(int *)(param_1 + (param_3 - 4)) = iVar4;
      return param_1;
    }
    if (param_3 < 0x11) {
      *(int *)(param_1 + 4) = iVar4;
      *(int *)param_1 = iVar4;
      *(int *)(param_1 + (param_3 - 4)) = iVar4;
      *(int *)(param_1 + (param_3 - 8)) = iVar4;
      return param_1;
    }
    *(int *)(param_1 + 0xc) = iVar4;
    *(int *)(param_1 + 8) = iVar4;
    *(int *)(param_1 + 4) = iVar4;
    *(int *)param_1 = iVar4;
  }
  else {
    iVar4 = (param_2 & 0xffU) * 0x1010101;
    pauVar5 = (undefined1 (*) [16])((uint)param_1 & 0xfffffff0);
    *(int *)(param_1 + 0xc) = iVar4;
    *(int *)(param_1 + 8) = iVar4;
    *(int *)(param_1 + 4) = iVar4;
    *(int *)param_1 = iVar4;
    auVar7 = pshuflw(ZEXT216(CONCAT11(uVar2,uVar2)),ZEXT216(CONCAT11(uVar2,uVar2)),0);
    uVar6 = (uint)(param_1 + (param_3 - (int)pauVar5) + -0x11) >> 4;
    auVar8._0_8_ = auVar7._0_8_;
    auVar8._8_4_ = auVar7._0_4_;
    auVar8._12_4_ = auVar7._4_4_;
    do {
      pauVar5 = pauVar5 + 1;
      *pauVar5 = auVar8;
      uVar6 = uVar6 - 1;
    } while (uVar6 != 0);
  }
  *(int *)(param_1 + (param_3 - 4)) = iVar4;
  *(int *)(param_1 + (param_3 - 8)) = iVar4;
  *(int *)(param_1 + (param_3 - 0xc)) = iVar4;
  *(int *)(param_1 + (param_3 - 0x10)) = iVar4;
  return param_1;
}


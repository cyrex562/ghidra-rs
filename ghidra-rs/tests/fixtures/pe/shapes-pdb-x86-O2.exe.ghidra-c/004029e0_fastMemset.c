
uchar * __cdecl fastMemset(uchar *param_1,int param_2,uint param_3)

{
  uchar uVar1;
  ushort uVar2;
  int iVar3;
  undefined1 (*pauVar4) [16];
  uint uVar5;
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  
  uVar1 = (uchar)param_2;
  if (param_3 < 0x21) {
    if (param_3 == 0) {
      return param_1;
    }
    if (param_3 < 5) {
      if (param_3 < 3) {
        *param_1 = uVar1;
        param_1[param_3 - 1] = uVar1;
        return param_1;
      }
      uVar2 = (ushort)(param_2 << 8) | (ushort)param_2 & 0xff;
      *(ushort *)param_1 = uVar2;
      *(ushort *)(param_1 + (param_3 - 2)) = uVar2;
      return param_1;
    }
    iVar3 = (param_2 & 0xffU) * 0x1010101;
    if (param_3 < 9) {
      *(int *)param_1 = iVar3;
      *(int *)(param_1 + (param_3 - 4)) = iVar3;
      return param_1;
    }
    if (param_3 < 0x11) {
      *(int *)(param_1 + 4) = iVar3;
      *(int *)param_1 = iVar3;
      *(int *)(param_1 + (param_3 - 4)) = iVar3;
      *(int *)(param_1 + (param_3 - 8)) = iVar3;
      return param_1;
    }
    *(int *)(param_1 + 0xc) = iVar3;
    *(int *)(param_1 + 8) = iVar3;
    *(int *)(param_1 + 4) = iVar3;
    *(int *)param_1 = iVar3;
  }
  else {
    iVar3 = (param_2 & 0xffU) * 0x1010101;
    pauVar4 = (undefined1 (*) [16])((uint)param_1 & 0xfffffff0);
    *(int *)(param_1 + 0xc) = iVar3;
    *(int *)(param_1 + 8) = iVar3;
    *(int *)(param_1 + 4) = iVar3;
    *(int *)param_1 = iVar3;
    auVar6 = pshuflw(ZEXT216(CONCAT11(uVar1,uVar1)),ZEXT216(CONCAT11(uVar1,uVar1)),0);
    uVar5 = (uint)(param_1 + (param_3 - (int)pauVar4) + -0x11) >> 4;
    auVar7._0_8_ = auVar6._0_8_;
    auVar7._8_4_ = auVar6._0_4_;
    auVar7._12_4_ = auVar6._4_4_;
    do {
      pauVar4 = pauVar4 + 1;
      *pauVar4 = auVar7;
      uVar5 = uVar5 - 1;
    } while (uVar5 != 0);
  }
  *(int *)(param_1 + (param_3 - 4)) = iVar3;
  *(int *)(param_1 + (param_3 - 8)) = iVar3;
  *(int *)(param_1 + (param_3 - 0xc)) = iVar3;
  *(int *)(param_1 + (param_3 - 0x10)) = iVar3;
  return param_1;
}


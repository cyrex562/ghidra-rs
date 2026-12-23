
uchar * __cdecl fastMemset(uchar *param_1,int param_2,ulong64 param_3)

{
  undefined1 (*pauVar1) [16];
  int iVar2;
  undefined1 (*pauVar3) [16];
  uchar uVar4;
  ushort uVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  
  uVar4 = (uchar)param_2;
  if (param_3 < 0x21) {
    if (param_3 == 0) {
      return param_1;
    }
    if (param_3 < 5) {
      if (param_3 < 3) {
        *param_1 = uVar4;
        param_1[param_3 - 1] = uVar4;
        return param_1;
      }
      uVar5 = (ushort)(param_2 << 8) | (ushort)param_2 & 0xff;
      *(ushort *)param_1 = uVar5;
      *(ushort *)(param_1 + (param_3 - 2)) = uVar5;
      return param_1;
    }
    if (param_3 < 9) {
      iVar2 = (param_2 & 0xffU) * 0x1010101;
      *(int *)param_1 = iVar2;
      *(int *)(param_1 + (param_3 - 4)) = iVar2;
      return param_1;
    }
    if (param_3 < 0x11) {
      lVar6 = (ulonglong)(param_2 & 0xff) * 0x101010101010101;
      *(longlong *)param_1 = lVar6;
      *(longlong *)(param_1 + (param_3 - 8)) = lVar6;
      return param_1;
    }
    auVar10 = pshuflw(ZEXT216(CONCAT11(uVar4,uVar4)),ZEXT216(CONCAT11(uVar4,uVar4)),0);
    auVar11._0_8_ = auVar10._0_8_;
    auVar11._8_4_ = auVar10._0_4_;
    auVar11._12_4_ = auVar10._4_4_;
    *(undefined1 (*) [16])param_1 = auVar11;
  }
  else {
    auVar10 = pshuflw(ZEXT216(CONCAT11(uVar4,uVar4)),ZEXT216(CONCAT11(uVar4,uVar4)),0);
    auVar11._0_8_ = auVar10._0_8_;
    auVar11._8_4_ = auVar10._0_4_;
    auVar11._12_4_ = auVar10._4_4_;
    *(undefined1 (*) [16])param_1 = auVar11;
    pauVar3 = (undefined1 (*) [16])((ulonglong)param_1 & 0xfffffffffffffff0);
    uVar7 = (ulonglong)(param_1 + (param_3 - (longlong)pauVar3) + -0x11) >> 4;
    if (uVar7 - 1 < 7) {
      uVar9 = 0;
    }
    else {
      uVar9 = 0;
      pauVar1 = pauVar3;
      do {
        pauVar1[1] = auVar11;
        pauVar1[2] = auVar11;
        pauVar1[3] = auVar11;
        pauVar1[4] = auVar11;
        pauVar1[5] = auVar11;
        pauVar1[6] = auVar11;
        pauVar1[7] = auVar11;
        pauVar1[8] = auVar11;
        uVar9 = uVar9 + 8;
        pauVar1 = pauVar1 + 8;
      } while ((uVar7 & 0xfffffffffffffff8) != uVar9);
      if ((uVar7 & 7) == 0) goto LAB_14000f38f;
    }
    uVar8 = 0;
    do {
      *(undefined1 (*) [16])(pauVar3[uVar9 + 1] + uVar8) = auVar11;
      uVar8 = uVar8 + 0x10;
    } while (((uint)uVar7 & 7) << 4 != uVar8);
  }
LAB_14000f38f:
  *(undefined1 (*) [16])(param_1 + (param_3 - 0x10)) = auVar11;
  return param_1;
}


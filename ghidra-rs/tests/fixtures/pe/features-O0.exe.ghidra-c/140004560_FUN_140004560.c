
undefined1 (*) [16]
FUN_140004560(undefined1 (*param_1) [16],uint param_2,ulonglong param_3,ulonglong param_4)

{
  code *pcVar1;
  undefined1 (*pauVar2) [16];
  int iVar3;
  undefined1 (*pauVar4) [16];
  undefined1 uVar5;
  ushort uVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  uVar5 = (undefined1)param_2;
  if (param_3 < 0x21) {
    if (param_3 == 0) {
      return param_1;
    }
    if (param_3 < 5) {
      if (param_3 < 3) {
        (*param_1)[0] = uVar5;
        param_1[-1][param_3 + 0xf] = uVar5;
        return param_1;
      }
      uVar6 = (ushort)(param_2 << 8) | (ushort)param_2 & 0xff;
      *(ushort *)*param_1 = uVar6;
      *(ushort *)(param_1[-1] + param_3 + 0xe) = uVar6;
      return param_1;
    }
    if (param_3 < 9) {
      iVar3 = (param_2 & 0xff) * 0x1010101;
      *(int *)*param_1 = iVar3;
      *(int *)(param_1[-1] + param_3 + 0xc) = iVar3;
      return param_1;
    }
    if (param_3 < 0x11) {
      lVar7 = (ulonglong)(param_2 & 0xff) * 0x101010101010101;
      *(longlong *)*param_1 = lVar7;
      *(longlong *)(param_1[-1] + param_3 + 8) = lVar7;
      return param_1;
    }
    auVar11 = pshuflw(ZEXT216(CONCAT11(uVar5,uVar5)),ZEXT216(CONCAT11(uVar5,uVar5)),0);
    auVar12._0_8_ = auVar11._0_8_;
    auVar12._8_4_ = auVar11._0_4_;
    auVar12._12_4_ = auVar11._4_4_;
    *param_1 = auVar12;
  }
  else {
    auVar11 = pshuflw(ZEXT216(CONCAT11(uVar5,uVar5)),ZEXT216(CONCAT11(uVar5,uVar5)),0);
    auVar12._0_8_ = auVar11._0_8_;
    auVar12._8_4_ = auVar11._0_4_;
    auVar12._12_4_ = auVar11._4_4_;
    *param_1 = auVar12;
    pauVar4 = (undefined1 (*) [16])((ulonglong)param_1 & 0xfffffffffffffff0);
    uVar8 = (longlong)param_1 + (param_3 - (longlong)pauVar4) + -0x11 >> 4;
    if (uVar8 - 1 < 7) {
      uVar10 = 0;
    }
    else {
      uVar10 = 0;
      pauVar2 = pauVar4;
      do {
        pauVar2[1] = auVar12;
        pauVar2[2] = auVar12;
        pauVar2[3] = auVar12;
        pauVar2[4] = auVar12;
        pauVar2[5] = auVar12;
        pauVar2[6] = auVar12;
        pauVar2[7] = auVar12;
        pauVar2[8] = auVar12;
        uVar10 = uVar10 + 8;
        pauVar2 = pauVar2 + 8;
      } while ((uVar8 & 0xfffffffffffffff8) != uVar10);
      if ((uVar8 & 7) == 0) goto LAB_14000466f;
    }
    uVar9 = 0;
    do {
      *(undefined1 (*) [16])(pauVar4[uVar10 + 1] + uVar9) = auVar12;
      uVar9 = uVar9 + 0x10;
    } while (((uint)uVar8 & 7) << 4 != uVar9);
  }
LAB_14000466f:
  *(undefined1 (*) [16])(param_1[-1] + param_3) = auVar12;
  return param_1;
}


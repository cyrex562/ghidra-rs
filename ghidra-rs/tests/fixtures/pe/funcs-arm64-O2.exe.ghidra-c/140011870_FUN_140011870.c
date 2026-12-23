
undefined1  [16] FUN_140011870(double param_1,double param_2)

{
  uint uVar1;
  ulonglong uVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  int iVar10;
  ulonglong uVar11;
  double dVar12;
  
  uVar8 = (longlong)param_2 * 2;
  if ((uVar8 == 0) || (NAN(param_2))) {
LAB_1400118d8:
    auVar6._8_8_ = 0;
    auVar6._0_8_ = (param_1 * param_2) / (param_1 * param_2);
    return auVar6;
  }
  uVar7 = (ulonglong)param_1 >> 0x34 & 0x7ff;
  if ((int)uVar7 == 0x7ff) goto LAB_1400118d8;
  if ((ulonglong)((longlong)param_1 * 2) <= uVar8) {
    dVar12 = param_1 * 0.0;
    if ((longlong)param_1 * 2 != uVar8) {
      dVar12 = param_1;
    }
    auVar5._8_8_ = 0;
    auVar5._0_8_ = dVar12;
    return auVar5;
  }
  uVar8 = (ulonglong)param_2 >> 0x34 & 0x7ff;
  iVar10 = (int)uVar8;
  if ((int)uVar7 == 0) {
    uVar7 = 0;
    uVar9 = ((ulonglong)param_1 & 0xfffffffffffff) >> 0x33;
    uVar11 = (longlong)param_1 << 0xc;
    while (uVar9 == 0) {
      uVar7 = (ulonglong)((int)uVar7 - 1);
      uVar9 = (uVar11 & 0x7fffffffffffffff) >> 0x3e;
      uVar11 = uVar11 << 1;
    }
    uVar9 = (longlong)param_1 << ((ulonglong)(1 - (int)uVar7) & 0x3f);
    if (iVar10 == 0) goto LAB_140011924;
LAB_1400118bc:
    uVar11 = (ulonglong)param_2 & 0xfffffffffffff | 0x10000000000000;
    if (iVar10 < (int)uVar7) {
LAB_140011964:
      do {
        uVar2 = uVar9 - uVar11;
        if ((-1 < (longlong)uVar2) && (uVar9 = uVar2, uVar2 == 0)) goto LAB_1400119dc;
        uVar1 = (int)uVar7 - 1;
        uVar7 = (ulonglong)uVar1;
        uVar9 = uVar9 * 2;
      } while ((int)uVar8 < (int)uVar1);
      uVar11 = uVar9 - uVar11;
      uVar7 = uVar8;
      goto joined_r0x000140011980;
    }
  }
  else {
    uVar9 = (ulonglong)param_1 & 0xfffffffffffff | 0x10000000000000;
    if (iVar10 != 0) goto LAB_1400118bc;
LAB_140011924:
    uVar8 = 0;
    uVar11 = ((ulonglong)param_2 & 0xfffffffffffff) >> 0x33;
    uVar2 = (longlong)param_2 << 0xc;
    while (iVar10 = (int)uVar8, uVar11 == 0) {
      uVar8 = (ulonglong)(iVar10 - 1);
      uVar11 = (uVar2 & 0x7fffffffffffffff) >> 0x3e;
      uVar2 = uVar2 << 1;
    }
    uVar11 = (longlong)param_2 << ((ulonglong)(1 - iVar10) & 0x3f);
    if (iVar10 < (int)uVar7) goto LAB_140011964;
  }
  uVar11 = uVar9 - uVar11;
joined_r0x000140011980:
  if (((longlong)uVar11 < 0) || (uVar9 = uVar11, uVar11 != 0)) {
    uVar8 = uVar9 >> 0x34;
    while (iVar10 = (int)uVar7, uVar8 == 0) {
      uVar7 = (ulonglong)(iVar10 - 1);
      uVar8 = uVar9 >> 0x33;
      uVar9 = uVar9 << 1;
    }
    uVar8 = uVar9 + 0xfff0000000000000 | uVar7 << 0x34;
    if (iVar10 < 1) {
      uVar8 = uVar9 >> ((ulonglong)(1 - iVar10) & 0x3f);
    }
    auVar3._8_8_ = 0;
    auVar3._0_8_ = uVar8 | (ulonglong)param_1 & 0x8000000000000000;
    return auVar3;
  }
LAB_1400119dc:
  auVar4._8_8_ = 0;
  auVar4._0_8_ = param_1 * 0.0;
  return auVar4;
}


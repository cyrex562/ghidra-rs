
undefined1  [16] FUN_1400195f8(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  longlong lVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  ulonglong uVar10;
  uint uVar11;
  uint uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  int iVar17;
  int iVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  
  uVar11 = (uint)(param_1 >> 0x34) & 0x7ff;
  uVar12 = (uint)(param_2 >> 0x34) & 0x7ff;
  uVar15 = param_2 & 0xfffffffffffff;
  uVar10 = (param_2 ^ param_1) & 0x8000000000000000;
  uVar13 = param_1 & 0xfffffffffffff;
  if ((uVar11 - 0x7ff < 0xfffff802) || (uVar12 - 0x7ff < 0xfffff802)) {
    uVar19 = param_1 & 0x7fffffffffffffff;
    if (0x7ff0000000000000 < uVar19) {
      auVar7._8_8_ = 0;
      auVar7._0_8_ = param_1 | 0x8000000000000;
      return auVar7;
    }
    uVar14 = param_2 & 0x7fffffffffffffff;
    if (0x7ff0000000000000 < uVar14) {
      auVar8._8_8_ = 0;
      auVar8._0_8_ = param_2 | 0x8000000000000;
      return auVar8;
    }
    if (uVar19 == 0x7ff0000000000000) {
      if (uVar14 == 0x7ff0000000000000) {
        return ZEXT816(0x7ff8000000000000);
      }
      goto LAB_14001972c;
    }
    if (uVar14 == 0x7ff0000000000000) goto LAB_140019868;
    if (uVar19 == 0) {
      uVar15 = 0x7ff8000000000000;
      if (uVar14 != 0) {
        uVar15 = uVar10;
      }
      auVar9._8_8_ = 0;
      auVar9._0_8_ = uVar15;
      return auVar9;
    }
    if (uVar14 == 0) goto LAB_14001972c;
    if (uVar19 >> 0x34 == 0) {
      uVar1 = (int)LZCOUNT(uVar13) + 0x75;
      uVar13 = uVar13 << ((ulonglong)uVar1 & 0x3f);
      iVar18 = 1 - (uVar1 & 0x7f);
    }
    else {
      iVar18 = 0;
    }
    uVar1 = (int)LZCOUNT(uVar15) + 0x75;
    iVar17 = (uVar1 & 0x7f) + iVar18 + -1;
    uVar19 = uVar15 << ((ulonglong)uVar1 & 0x3f);
    if (uVar14 >> 0x34 != 0) {
      iVar17 = iVar18;
      uVar19 = uVar15;
    }
    uVar15 = uVar19;
  }
  else {
    iVar17 = 0;
  }
  uVar14 = uVar15 | 0x10000000000000;
  uVar11 = iVar17 + (uVar11 - uVar12);
  uVar12 = 0x7504f333 - (int)(uVar14 >> 0x15);
  uVar19 = (-(((uVar15 & 0x1fffffffe00000 | 0x10000000000000) >> 0x15) * (ulonglong)uVar12 >> 0x20)
           & 0xffffffff) * (ulonglong)uVar12 >> 0x1f;
  uVar19 = (uVar19 & 0xffffffff) *
           (-((uVar19 & 0xffffffff) * ((uVar15 & 0x1fffffffe00000 | 0x10000000000000) >> 0x15) >>
             0x20) & 0xffffffff) >> 0x1f;
  uVar19 = ((uVar19 & 0xffffffff) *
            (-((uVar19 & 0xffffffff) * ((uVar15 & 0x1fffffffe00000 | 0x10000000000000) >> 0x15) >>
              0x20) & 0xffffffff) >> 0x1f) + 0xffffffff;
  uVar15 = -(((uVar15 & 0x1fffff) * 0x800 * (uVar19 & 0xffffffff) >> 0x20) +
            ((uVar15 & 0x1fffffffe00000 | 0x10000000000000) >> 0x15) * (uVar19 & 0xffffffff));
  uVar16 = (((uVar15 & 0xffffffff) * (uVar19 & 0xffffffff) >> 0x20) +
           (uVar15 >> 0x20) * (uVar19 & 0xffffffff)) - 2;
  uVar20 = uVar13 >> 0x1e & 0xffffffff | 0x400000;
  uVar19 = (uVar16 & 0xffffffff) * uVar20;
  uVar15 = (uVar16 >> 0x20) * (uVar13 << 2 & 0xffffffff);
  uVar15 = (uVar19 >> 0x20) + (uVar16 >> 0x20) * uVar20 + (uVar15 >> 0x20) +
           ((uVar15 & 0xffffffff) + ((uVar16 & 0xffffffff) * (uVar13 << 2 & 0xffffffff) >> 0x20) +
            (uVar19 & 0xffffffff) >> 0x20);
  lVar2 = (uVar13 << 0x35) - uVar15 * uVar14;
  uVar12 = uVar11 - 1;
  if (uVar15 >> 0x35 != 0) {
    lVar2 = (uVar13 << 0x34) - (uVar15 >> 1) * uVar14;
    uVar15 = uVar15 >> 1;
    uVar12 = uVar11;
  }
  if (0x3ff < (int)uVar12) {
LAB_14001972c:
    auVar3._8_8_ = 0;
    auVar3._0_8_ = uVar10 | 0x7ff0000000000000;
    return auVar3;
  }
  uVar13 = lVar2 << 1;
  if (-0x3ff < (int)uVar12) {
    uVar10 = uVar15 & 0xfffffffffffff | uVar10;
    if (uVar14 <= uVar13) {
      uVar10 = uVar10 + 1;
    }
    auVar6._8_8_ = 0;
    auVar6._0_8_ = uVar10 + ((ulonglong)(uVar12 + 0x3ff) << 0x34);
    return auVar6;
  }
  if (uVar12 + 0x3ff == 0) {
    uVar19 = uVar15 & 0xfffffffffffff;
    if (uVar14 <= uVar13) {
      uVar19 = uVar19 + 1;
    }
    if (uVar19 == 0x10000000000000) {
      auVar5._8_8_ = 0;
      auVar5._0_8_ = uVar10 | 0x10000000000000;
      return auVar5;
    }
  }
  else if (uVar12 < 0xfffffbcd) goto LAB_140019868;
  uVar10 = uVar15 + (uVar14 <= uVar13) >> ((ulonglong)(-uVar12 - 0x3fe) & 0x3f) & 0xfffffffffffff |
           uVar10;
LAB_140019868:
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar10;
  return auVar4;
}


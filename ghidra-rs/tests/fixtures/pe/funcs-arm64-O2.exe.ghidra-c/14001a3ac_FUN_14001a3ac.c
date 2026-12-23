
undefined1  [16] FUN_14001a3ac(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  ulonglong uVar6;
  uint uVar7;
  uint uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  int iVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  
  uVar7 = (uint)(param_1 >> 0x34) & 0x7ff;
  uVar8 = (uint)(param_2 >> 0x34) & 0x7ff;
  uVar10 = param_2 & 0xfffffffffffff;
  uVar6 = (param_2 ^ param_1) & 0x8000000000000000;
  uVar9 = param_1 & 0xfffffffffffff;
  if ((uVar7 - 0x7ff < 0xfffff802) || (uVar8 - 0x7ff < 0xfffff802)) {
    uVar11 = param_1 & 0x7fffffffffffffff;
    if (0x7ff0000000000000 < uVar11) {
      auVar4._8_8_ = 0;
      auVar4._0_8_ = param_1 | 0x8000000000000;
      return auVar4;
    }
    uVar14 = param_2 & 0x7fffffffffffffff;
    if (0x7ff0000000000000 < uVar14) {
      auVar5._8_8_ = 0;
      auVar5._0_8_ = param_2 | 0x8000000000000;
      return auVar5;
    }
    uVar13 = uVar14;
    if ((uVar11 != 0x7ff0000000000000) && (uVar13 = uVar11, uVar14 != 0x7ff0000000000000)) {
      if ((uVar11 == 0) || (uVar14 == 0)) goto LAB_14001a468;
      if (uVar11 >> 0x34 == 0) {
        uVar1 = (int)LZCOUNT(uVar9) + 0x75;
        uVar9 = uVar9 << ((ulonglong)uVar1 & 0x3f);
        iVar12 = 1 - (uVar1 & 0x7f);
      }
      else {
        iVar12 = 0;
      }
      if (uVar14 >> 0x34 == 0) {
        uVar1 = (int)LZCOUNT(uVar10) + 0x75;
        uVar10 = uVar10 << ((ulonglong)uVar1 & 0x3f);
        iVar12 = (iVar12 - (uVar1 & 0x7f)) + 1;
      }
      goto LAB_14001a3f0;
    }
    if (uVar13 == 0) {
      return ZEXT816(0x7ff8000000000000);
    }
  }
  else {
    iVar12 = 0;
LAB_14001a3f0:
    uVar14 = uVar9 >> 0x20 | 0x100000;
    uVar13 = (uVar10 << 0xb & 0xffffffff) * (uVar9 & 0xffffffff);
    uVar15 = uVar14 * (uVar10 << 0xb & 0xffffffff);
    uVar11 = uVar10 >> 0x15 & 0xffffffff | 0x80000000;
    uVar10 = uVar11 * (uVar9 & 0xffffffff);
    uVar9 = (uVar13 >> 0x20) + (uVar10 & 0xffffffff) + (uVar15 & 0xffffffff);
    uVar10 = (uVar15 >> 0x20) + uVar11 * uVar14 + (uVar10 >> 0x20) + (uVar9 >> 0x20);
    uVar11 = uVar10 & 0x10000000000000;
    iVar12 = uVar7 + uVar8 + iVar12 + (uint)(uVar11 >> 0x34);
    uVar7 = iVar12 - 0x3ff;
    uVar14 = (uVar9 & 0xffffffff) >> 0x1f | uVar10 * 2;
    if (uVar11 != 0) {
      uVar14 = uVar10;
    }
    if ((int)uVar7 < 0x7ff) {
      uVar9 = (uVar13 & 0xffffffff | uVar9 << 0x20) << (uVar11 >> 0x34 ^ 1);
      uVar10 = (ulonglong)(iVar12 - 0x400);
      if (0 < (int)uVar7) {
        uVar11 = uVar14 & 0xfffffffffffff | (ulonglong)uVar7 << 0x34;
LAB_14001a520:
        if (0x8000000000000000 < uVar9) {
          uVar11 = uVar11 + 1;
        }
        uVar10 = uVar11 & 1;
        if (uVar9 != 0x8000000000000000) {
          uVar10 = 0;
        }
        auVar3._8_8_ = 0;
        auVar3._0_8_ = uVar10 + uVar11 | uVar6;
        return auVar3;
      }
      uVar7 = 1 - uVar7;
      if (uVar7 < 0x40) {
        uVar11 = uVar14 >> ((ulonglong)uVar7 & 0x3f);
        uVar9 = uVar14 << (uVar10 & 0x3f) | uVar9 >> ((ulonglong)uVar7 & 0x3f) |
                (ulonglong)(uVar9 << (uVar10 & 0x3f) != 0);
        goto LAB_14001a520;
      }
      goto LAB_14001a468;
    }
  }
  uVar6 = uVar6 | 0x7ff0000000000000;
LAB_14001a468:
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar6;
  return auVar2;
}


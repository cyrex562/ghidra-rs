
ulonglong FUN_14001d8a0(void)

{
  ulonglong uVar1;
  byte bVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  int iVar7;
  ulonglong uVar8;
  uint uVar9;
  ulonglong uVar10;
  longlong lVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  undefined1 in_XMM0 [16];
  undefined1 in_XMM1 [16];
  
  uVar4 = in_XMM0._0_8_;
  uVar9 = in_XMM0._4_4_ >> 0x14 & 0x7ff;
  uVar3 = in_XMM1._0_8_;
  uVar5 = in_XMM1._4_4_ >> 0x14 & 0x7ff;
  uVar1 = (uVar3 ^ uVar4) & 0x8000000000000000;
  uVar10 = uVar4 & 0xfffffffffffff;
  uVar12 = uVar3 & 0xfffffffffffff;
  if ((uVar9 - 0x7ff < 0xfffff802) || (iVar7 = 0, uVar5 - 0x7ff < 0xfffff802)) {
    uVar14 = uVar4 & 0x7fffffffffffffff;
    if (0x7ff0000000000000 < uVar14) {
      return uVar4 | 0x8000000000000;
    }
    uVar4 = uVar3 & 0x7fffffffffffffff;
    if (0x7ff0000000000000 < uVar4) {
      return uVar3 | 0x8000000000000;
    }
    if (uVar14 == 0x7ff0000000000000) {
      if (uVar4 == 0x7ff0000000000000) {
        return 0x7ff8000000000000;
      }
      goto code_r0x00014001dad3;
    }
    if (uVar4 == 0x7ff0000000000000) {
      return uVar1;
    }
    if (uVar14 == 0) {
      if (uVar4 == 0) {
        return 0x7ff8000000000000;
      }
      return uVar1;
    }
    if (uVar4 == 0) goto code_r0x00014001dad3;
    iVar7 = 0;
    if (uVar14 < 0x10000000000000) {
      lVar11 = 0x3f;
      if (uVar10 != 0) {
        for (; uVar10 >> lVar11 == 0; lVar11 = lVar11 + -1) {
        }
      }
      bVar2 = ((byte)lVar11 ^ 0x3f) + 0x75;
      uVar10 = uVar10 << (bVar2 & 0x3f);
      iVar7 = 1 - (bVar2 & 0x7f);
    }
    if (uVar4 < 0x10000000000000) {
      lVar11 = 0x3f;
      if (uVar12 != 0) {
        for (; uVar12 >> lVar11 == 0; lVar11 = lVar11 + -1) {
        }
      }
      bVar2 = ((byte)lVar11 ^ 0x3f) + 0x75;
      uVar12 = uVar12 << (bVar2 & 0x3f);
      iVar7 = iVar7 + (bVar2 & 0x7f) + -1;
    }
  }
  uVar4 = uVar12 | 0x10000000000000;
  uVar5 = (uVar9 - uVar5) + iVar7;
  uVar3 = (ulonglong)(0x7504f333 - (int)(uVar4 >> 0x15));
  uVar14 = (uVar12 & 0x1fffffffe00000 | 0x10000000000000) >> 0x15;
  uVar3 = (uint)-(int)(uVar3 * uVar14 >> 0x20) * uVar3 >> 0x1f & 0xffffffff;
  uVar3 = (uint)-(int)(uVar3 * uVar14 >> 0x20) * uVar3 >> 0x1f & 0xffffffff;
  uVar3 = (ulonglong)((int)((uint)-(int)(uVar3 * uVar14 >> 0x20) * uVar3 >> 0x1f) - 1);
  uVar12 = -(((uint)((int)uVar12 << 0xb) * uVar3 >> 0x20) + uVar14 * uVar3);
  uVar13 = (((uVar12 & 0xffffffff) * uVar3 >> 0x20) + (uVar12 >> 0x20) * uVar3) - 2;
  uVar3 = uVar10 * 4 & 0xffffffff;
  uVar14 = uVar13 & 0xffffffff;
  uVar13 = uVar13 >> 0x20;
  uVar12 = uVar3 * uVar13;
  uVar8 = (uVar10 & 0x3fffffffffffffff) >> 0x1e | 0x400000;
  uVar6 = uVar14 * uVar8;
  uVar3 = ((uVar6 & 0xffffffff) + (uVar12 & 0xffffffff) + (uVar14 * uVar3 >> 0x20) >> 0x20) +
          (uVar6 >> 0x20) + uVar8 * uVar13 + (uVar12 >> 0x20);
  if (uVar3 >> 0x35 == 0) {
    lVar11 = (uVar10 << 0x35) - uVar3 * uVar4;
    uVar5 = uVar5 - 1;
  }
  else {
    uVar3 = uVar3 >> 1;
    lVar11 = (uVar10 << 0x34) - uVar3 * uVar4;
  }
  if ((int)uVar5 < 0x400) {
    uVar10 = lVar11 * 2;
    if ((int)uVar5 < -0x3fe) {
      if (uVar5 + 0x3ff == 0) {
        uVar4 = (ulonglong)(uVar4 <= uVar10);
        if ((uVar3 & 0xfffffffffffff) + uVar4 == 0x10000000000000) {
          return uVar1 + 0x10000000000000;
        }
      }
      else {
        if (uVar5 < 0xfffffbcd) {
          return uVar1;
        }
        uVar4 = (ulonglong)(uVar4 <= uVar10);
      }
      uVar1 = uVar3 + uVar4 >> (2U - (char)uVar5 & 0x3f) & 0xfffffffffffff | uVar1;
    }
    else {
      uVar1 = (((uVar3 & 0xfffffffffffff | uVar1) + 1) - (ulonglong)(uVar10 < uVar4)) +
              ((ulonglong)(uVar5 + 0x3ff) << 0x34);
    }
    return uVar1;
  }
code_r0x00014001dad3:
  return uVar1 | 0x7ff0000000000000;
}


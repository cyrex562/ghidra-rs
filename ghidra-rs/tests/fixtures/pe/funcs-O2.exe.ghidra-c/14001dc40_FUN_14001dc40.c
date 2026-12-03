
ulonglong FUN_14001dc40(void)

{
  longlong lVar1;
  byte bVar2;
  ulonglong uVar3;
  byte bVar4;
  uint uVar5;
  ulonglong uVar6;
  int iVar7;
  ulonglong uVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  undefined1 in_XMM0 [16];
  undefined1 in_XMM1 [16];
  
  uVar12 = in_XMM0._0_8_;
  uVar5 = in_XMM0._4_4_ >> 0x14 & 0x7ff;
  uVar3 = in_XMM1._0_8_;
  uVar9 = in_XMM1._4_4_ >> 0x14 & 0x7ff;
  uVar8 = (uVar3 ^ uVar12) & 0x8000000000000000;
  uVar10 = uVar12 & 0xfffffffffffff;
  uVar6 = uVar3 & 0xfffffffffffff;
  if ((uVar5 - 0x7ff < 0xfffff802) || (iVar7 = 0, uVar9 - 0x7ff < 0xfffff802)) {
    uVar11 = uVar12 & 0x7fffffffffffffff;
    if (0x7ff0000000000000 < uVar11) {
      return uVar12 | 0x8000000000000;
    }
    uVar12 = uVar3 & 0x7fffffffffffffff;
    if (0x7ff0000000000000 < uVar12) {
      return uVar3 | 0x8000000000000;
    }
    uVar3 = uVar12;
    if ((uVar11 == 0x7ff0000000000000) || (uVar3 = uVar11, uVar12 == 0x7ff0000000000000)) {
      if (uVar3 == 0) {
        return 0x7ff8000000000000;
      }
      return uVar8 | 0x7ff0000000000000;
    }
    if (uVar11 == 0) {
      return uVar8;
    }
    if (uVar12 == 0) {
      return uVar8;
    }
    iVar7 = 0;
    if (uVar11 < 0x10000000000000) {
      lVar1 = 0x3f;
      if (uVar10 != 0) {
        for (; uVar10 >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      bVar2 = ((byte)lVar1 ^ 0x3f) + 0x75;
      uVar10 = uVar10 << (bVar2 & 0x3f);
      iVar7 = 1 - (bVar2 & 0x7f);
    }
    if (uVar12 < 0x10000000000000) {
      lVar1 = 0x3f;
      if (uVar6 != 0) {
        for (; uVar6 >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      bVar2 = ((byte)lVar1 ^ 0x3f) + 0x75;
      uVar6 = uVar6 << (bVar2 & 0x3f);
      iVar7 = (iVar7 - (bVar2 & 0x7f)) + 1;
    }
  }
  lVar1 = (uVar6 & 0x1fffff) * 0x800;
  uVar3 = lVar1 * (uVar10 & 0xffffffff);
  uVar12 = (uVar6 & 0x1fffffffffffff) >> 0x15 | 0x80000000;
  uVar13 = (uVar10 & 0xffffffff) * uVar12;
  uVar11 = uVar10 >> 0x20 | 0x100000;
  uVar6 = lVar1 * uVar11;
  uVar10 = (uVar6 & 0xffffffff) + (uVar3 >> 0x20) + (uVar13 & 0xffffffff);
  uVar3 = uVar3 & 0xffffffff | uVar10 << 0x20;
  uVar6 = (uVar10 >> 0x20) + (uVar6 >> 0x20) + uVar11 * uVar12 + (uVar13 >> 0x20);
  iVar7 = uVar5 + uVar9 + iVar7;
  uVar5 = iVar7 - 0x3ff;
  if ((uVar6 & 0x10000000000000) == 0) {
    uVar6 = uVar6 * 2 | (uVar10 & 0xffffffff) >> 0x1f;
    uVar3 = uVar3 * 2;
  }
  else {
    uVar5 = iVar7 - 0x3fe;
  }
  if (0x7fe < (int)uVar5) {
    return uVar8 | 0x7ff0000000000000;
  }
  if ((int)uVar5 < 1) {
    if (0x3f < 1 - uVar5) {
      return uVar8;
    }
    bVar4 = (char)uVar5 - 1;
    bVar2 = (byte)(1 - uVar5);
    uVar10 = uVar6 >> (bVar2 & 0x3f);
    uVar3 = (ulonglong)(uVar3 << (bVar4 & 0x3f) != 0) |
            uVar3 >> (bVar2 & 0x3f) | uVar6 << (bVar4 & 0x3f);
  }
  else {
    uVar10 = (ulonglong)uVar5 << 0x34 | uVar6 & 0xfffffffffffff;
  }
  lVar1 = (0x8000000000000000 < uVar3) + uVar10;
  return (ulonglong)((uint)lVar1 & (uint)(uVar3 == 0x8000000000000000)) + lVar1 | uVar8;
}


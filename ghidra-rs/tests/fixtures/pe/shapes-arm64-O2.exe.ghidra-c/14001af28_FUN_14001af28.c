
uint FUN_14001af28(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  ulonglong uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  
  uVar5 = param_1 >> 0x17 & 0xff;
  uVar6 = param_2 >> 0x17 & 0xff;
  uVar9 = param_2 & 0x7fffff;
  uVar1 = (param_2 ^ param_1) & 0x80000000;
  uVar7 = param_1 & 0x7fffff;
  if ((uVar5 - 0xff < 0xffffff02) || (uVar6 - 0xff < 0xffffff02)) {
    uVar11 = param_1 & 0x7fffffff;
    if (0x7f800000 < uVar11) {
      return param_1 | 0x400000;
    }
    uVar2 = param_2 & 0x7fffffff;
    if (0x7f800000 < uVar2) {
      return param_2 | 0x400000;
    }
    uVar3 = uVar2;
    if ((uVar11 == 0x7f800000) || (uVar3 = uVar11, uVar2 == 0x7f800000)) {
      if (uVar3 == 0) {
        return 0x7fc00000;
      }
      goto LAB_14001afa8;
    }
    if (uVar11 == 0) {
      return uVar1;
    }
    if (uVar2 == 0) {
      return uVar1;
    }
    if (uVar11 < 0x800000) {
      uVar11 = (int)LZCOUNT(uVar7) + 0x38;
      uVar7 = uVar7 << (ulonglong)(uVar11 & 0x1f);
      iVar10 = 1 - (uVar11 & 0x3f);
    }
    else {
      iVar10 = 0;
    }
    if (uVar2 < 0x800000) {
      uVar11 = (int)LZCOUNT(uVar9) + 0x38;
      uVar9 = uVar9 << (ulonglong)(uVar11 & 0x1f);
      iVar10 = (iVar10 - (uVar11 & 0x3f)) + 1;
    }
  }
  else {
    iVar10 = 0;
  }
  uVar8 = (ulonglong)(uVar9 << 8 | 0x80000000) * (ulonglong)(uVar7 | 0x800000);
  uVar11 = (uint)(uVar8 >> 0x20);
  uVar7 = (uVar11 & 0x800000) >> 0x17;
  uVar9 = (uint)(((ulonglong)uVar11 << 0x20 | uVar8 & 0xffffffff) >> 0x1f);
  if ((uVar8 >> 0x20 & 0x800000) != 0) {
    uVar9 = uVar11;
  }
  iVar10 = uVar5 + uVar6 + iVar10 + uVar7;
  iVar4 = iVar10 + -0x7f;
  if (iVar4 < 0xff) {
    uVar7 = (int)uVar8 << (ulonglong)(uVar7 ^ 1);
    uVar5 = iVar10 - 0x80;
    if (iVar4 < 1) {
      uVar11 = 1 - iVar4;
      if (0x1f < uVar11) {
        return uVar1;
      }
      uVar6 = uVar9 >> (ulonglong)(uVar11 & 0x1f);
      uVar7 = uVar9 << (ulonglong)(uVar5 & 0x1f) | uVar7 >> (ulonglong)(uVar11 & 0x1f) |
              (uint)(uVar7 << (ulonglong)(uVar5 & 0x1f) != 0);
    }
    else {
      uVar6 = uVar9 & 0x7fffff | iVar4 * 0x800000;
    }
    if (0x80000000 < uVar7) {
      uVar6 = uVar6 + 1;
    }
    uVar9 = uVar6 & 1;
    if (uVar7 != 0x80000000) {
      uVar9 = 0;
    }
    return uVar9 + uVar6 | uVar1;
  }
LAB_14001afa8:
  return uVar1 | 0x7f800000;
}


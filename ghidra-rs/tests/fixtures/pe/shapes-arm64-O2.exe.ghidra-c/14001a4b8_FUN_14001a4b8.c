
uint FUN_14001a4b8(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  
  uVar5 = param_1 >> 10 & 0x1f;
  uVar6 = param_2 >> 10 & 0x1f;
  uVar8 = param_2 & 0x3ff;
  uVar1 = (param_2 ^ param_1) & 0xffff8000;
  uVar7 = param_1 & 0x3ff;
  if (uVar5 - 0x1f < 0xffffffe2 || uVar6 - 0x1f < 0xffffffe2) {
    uVar2 = param_1 & 0x7fff;
    if (0x7c00 < uVar2) {
      return param_1 | 0x200;
    }
    uVar3 = param_2 & 0x7fff;
    if (0x7c00 < uVar3) {
      return param_2 | 0x200;
    }
    uVar4 = uVar3;
    if ((uVar2 == 0x7c00) || (uVar4 = uVar2, uVar3 == 0x7c00)) {
      if (uVar4 == 0) {
        return 0x7e00;
      }
      goto LAB_14001a564;
    }
    if (uVar2 == 0) {
      return uVar1;
    }
    if (uVar3 == 0) {
      return uVar1;
    }
    if (uVar2 < 0x400) {
      uVar2 = (int)LZCOUNT(uVar7) + 0xb;
      uVar7 = uVar7 << (ulonglong)(uVar2 & 0x1f);
      iVar9 = 1 - (uVar2 & 0x1f);
    }
    else {
      iVar9 = 0;
    }
    if (uVar3 < 0x400) {
      uVar2 = (int)LZCOUNT(uVar8) + 0xb;
      uVar8 = uVar8 << (ulonglong)(uVar2 & 0x1f);
      iVar9 = (iVar9 - (uVar2 & 0x1f)) + 1;
    }
  }
  else {
    iVar9 = 0;
  }
  uVar7 = ((uVar8 & 0x7ff) << 5 | 0x8000) * (uVar7 & 0xffff | 0x400);
  uVar2 = uVar7 >> 0x10;
  uVar3 = (uVar2 & 0x400) >> 10;
  iVar9 = uVar6 + uVar5 + iVar9 + uVar3 + -0xf;
  uVar8 = (uint)(CONCAT44(uVar2,uVar7 * 0x10000) >> 0x1f);
  if ((uVar2 & 0x400) != 0) {
    uVar8 = uVar2;
  }
  if (iVar9 < 0x1f) {
    uVar7 = uVar7 << (ulonglong)(uVar3 ^ 1);
    if (iVar9 < 1) {
      uVar5 = 1 - iVar9;
      if (0xf < uVar5) {
        return uVar1;
      }
      uVar6 = (uVar8 & 0xffff) >> (ulonglong)(uVar5 & 0x1f);
      uVar7 = uVar8 << (ulonglong)(-uVar5 & 0xf) | (uVar7 & 0xffff) >> (ulonglong)(uVar5 & 0x1f) |
              (uint)((uVar7 << (ulonglong)(-uVar5 & 0xf) & 0xffff) != 0);
    }
    else {
      uVar6 = uVar8 & 0x3ff | iVar9 * 0x400;
    }
    if (0x8000 < (uVar7 & 0xffff)) {
      uVar6 = uVar6 + 1;
    }
    return ((uVar7 & 0xffff) == 0x8000 & uVar6) + uVar6 | uVar1;
  }
LAB_14001a564:
  return uVar1 | 0x7c00;
}


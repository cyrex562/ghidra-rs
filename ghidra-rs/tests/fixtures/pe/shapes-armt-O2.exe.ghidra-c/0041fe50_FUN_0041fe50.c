
uint FUN_0041fe50(uint param_1,uint param_2)

{
  longlong lVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  bool bVar10;
  
  uVar5 = 0xffffff01;
  uVar8 = (param_2 ^ param_1) & 0x80000000;
  uVar4 = param_2 & 0x7fffff;
  uVar2 = param_1 & 0x7fffff;
  bVar10 = 0xffffff01 < (param_1 >> 0x17 & 0xff) - 0xff;
  if (bVar10) {
    uVar5 = (param_2 >> 0x17 & 0xff) - 0xff;
  }
  if (bVar10 && 0xffffff01 < uVar5) {
    iVar9 = 0;
  }
  else {
    uVar5 = param_1 & 0x7fffffff;
    if (0x7f800000 < uVar5) {
      return param_1 | 0x400000;
    }
    uVar6 = param_2 & 0x7fffffff;
    if (0x7f800000 < uVar6) {
      return param_2 | 0x400000;
    }
    if (uVar5 == 0x7f800000) {
      if (uVar6 == 0) {
        return 0x7fc00000;
      }
      goto LAB_0041ff22;
    }
    if (uVar6 == 0x7f800000) {
      if (uVar5 == 0) {
        return 0x7fc00000;
      }
      goto LAB_0041ff22;
    }
    if (uVar5 == 0 || uVar6 == 0) {
      return uVar8;
    }
    if (uVar5 < 0x800000) {
      uVar5 = LZCOUNT(uVar2) + 0x38U & 0x3f;
      iVar9 = 1 - uVar5;
      uVar2 = uVar2 << uVar5;
    }
    else {
      iVar9 = 0;
    }
    if (uVar6 < 0x800000) {
      uVar5 = LZCOUNT(uVar4) + 0x38U & 0x3f;
      uVar4 = uVar4 << uVar5;
      iVar9 = (iVar9 - uVar5) + 1;
    }
  }
  lVar1 = (ulonglong)(uVar4 << 8 | 0x80000000) * (ulonglong)(uVar2 | 0x800000);
  iVar9 = ((param_2 & 0x7fffffff) >> 0x17) + ((param_1 & 0x7fffffff) >> 0x17) + iVar9;
  iVar3 = iVar9 + -0x7f;
  if ((int)((ulonglong)lVar1 >> 0x20) << 8 < 0) {
    iVar3 = iVar9 + -0x7e;
  }
  else {
    lVar1 = lVar1 * 2;
  }
  if (iVar3 < 0xff) {
    uVar2 = (uint)((ulonglong)lVar1 >> 0x20);
    uVar5 = (uint)lVar1;
    if (iVar3 < 1) {
      uVar4 = 1 - iVar3;
      if (0x1f < uVar4) {
        return uVar8;
      }
      uVar6 = iVar3 - 1U & 0x1f;
      uVar7 = uVar5 >> (uVar4 & 0xff) | uVar2 << uVar6;
      iVar9 = uVar5 << uVar6;
      uVar5 = uVar7;
      if (iVar9 != 0) {
        uVar5 = uVar7 | 1;
      }
      uVar2 = uVar2 >> (uVar4 & 0xff);
    }
    else {
      uVar2 = uVar2 & 0x7fffff | iVar3 << 0x17;
    }
    if (0x80000000 < uVar5) {
      uVar2 = uVar2 + 1;
    }
    if (uVar5 == 0x80000000) {
      uVar2 = uVar2 + (uVar2 & 1);
    }
    return uVar2 | uVar8;
  }
LAB_0041ff22:
  return uVar8 | 0x7f800000;
}


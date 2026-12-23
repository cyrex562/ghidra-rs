
uint FUN_0041e678(uint param_1,uint param_2)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  bool bVar9;
  
  uVar4 = 0xffffff01;
  uVar7 = (param_2 ^ param_1) & 0x80000000;
  uVar2 = param_2 & 0x7fffff;
  uVar3 = param_1 & 0x7fffff;
  bVar9 = 0xffffff01 < (param_1 >> 0x17 & 0xff) - 0xff;
  if (bVar9) {
    uVar4 = (param_2 >> 0x17 & 0xff) - 0xff;
  }
  if (bVar9 && 0xffffff01 < uVar4) {
    iVar8 = 0;
  }
  else {
    uVar4 = param_1 & 0x7fffffff;
    if (0x7f800000 < uVar4) {
      return param_1 | 0x400000;
    }
    uVar6 = param_2 & 0x7fffffff;
    if (0x7f800000 < uVar6) {
      return param_2 | 0x400000;
    }
    if (uVar4 == 0x7f800000) {
      if (uVar6 == 0x7f800000) {
        return 0x7fc00000;
      }
      goto LAB_0041e7d0;
    }
    if (uVar6 == 0x7f800000) {
      return uVar7;
    }
    if (uVar4 == 0) {
      if (uVar6 == 0) {
        uVar7 = 0x7fc00000;
      }
      return uVar7;
    }
    if (uVar6 == 0) goto LAB_0041e7d0;
    if (uVar4 < 0x800000) {
      uVar4 = LZCOUNT(uVar3) + 0x38U & 0x3f;
      iVar8 = 1 - uVar4;
      uVar3 = uVar3 << uVar4;
    }
    else {
      iVar8 = 0;
    }
    if (uVar6 < 0x800000) {
      uVar4 = LZCOUNT(uVar2) + 0x38U & 0x3f;
      uVar2 = uVar2 << uVar4;
      iVar8 = uVar4 + iVar8 + -1;
    }
  }
  uVar2 = uVar2 | 0x800000;
  uVar6 = uVar2 * -0x100 + 0x7504f333;
  uVar5 = uVar2 << 8;
  uVar4 = (((param_1 & 0x7fffffff) >> 0x17) - ((param_2 & 0x7fffffff) >> 0x17)) + iVar8;
  lVar1 = (ulonglong)(uint)-(int)((ulonglong)uVar6 * (ulonglong)uVar5 >> 0x20) * (ulonglong)uVar6;
  uVar6 = (uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1;
  lVar1 = (ulonglong)uVar6 * (ulonglong)(uint)-(int)((ulonglong)uVar6 * (ulonglong)uVar5 >> 0x20);
  uVar6 = (uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1;
  lVar1 = (ulonglong)uVar6 * (ulonglong)(uint)-(int)((ulonglong)uVar6 * (ulonglong)uVar5 >> 0x20);
  uVar6 = (uint)((ulonglong)(((uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1) - 2) *
                 (ulonglong)(uVar3 << 1 | 0x1000000) >> 0x20);
  if (uVar6 < 0x1000000) {
    uVar4 = uVar4 - 1;
    iVar8 = uVar3 * 0x1000000 - uVar2 * uVar6;
  }
  else {
    uVar6 = uVar6 >> 1;
    iVar8 = uVar3 * 0x800000 - uVar6 * uVar2;
  }
  if ((int)uVar4 < 0x80) {
    uVar3 = iVar8 << 1;
    if (-0x7f < (int)uVar4) {
      uVar7 = uVar6 & 0x7fffff | uVar7;
      if (uVar2 <= uVar3) {
        uVar7 = uVar7 + 1;
      }
      return uVar7 + (uVar4 + 0x7f) * 0x800000;
    }
    if (uVar4 + 0x7f == 0) {
      uVar5 = uVar6 & 0x7fffff;
      if (uVar2 <= uVar3) {
        uVar5 = uVar5 + 1;
      }
      if (0x7fffff < uVar5) {
        return uVar7 | 0x800000;
      }
    }
    else if (uVar4 < 0xffffff6a) {
      return uVar7;
    }
    if (uVar2 <= uVar3) {
      uVar6 = uVar6 + 1;
    }
    return uVar6 >> (-uVar4 - 0x7e & 0xff) & 0x7fffff | uVar7;
  }
LAB_0041e7d0:
  return uVar7 | 0x7f800000;
}


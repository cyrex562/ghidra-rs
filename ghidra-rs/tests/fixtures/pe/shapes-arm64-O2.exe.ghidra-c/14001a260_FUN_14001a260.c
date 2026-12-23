
uint FUN_14001a260(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  ulonglong uVar9;
  uint uVar10;
  
  uVar3 = param_1 >> 0x17 & 0xff;
  uVar4 = param_2 >> 0x17 & 0xff;
  uVar10 = param_2 & 0x7fffff;
  uVar5 = (param_2 ^ param_1) & 0x80000000;
  uVar6 = param_1 & 0x7fffff;
  if ((uVar3 - 0xff < 0xffffff02) || (uVar4 - 0xff < 0xffffff02)) {
    uVar2 = param_1 & 0x7fffffff;
    if (0x7f800000 < uVar2) {
      return param_1 | 0x400000;
    }
    uVar1 = param_2 & 0x7fffffff;
    if (0x7f800000 < uVar1) {
      return param_2 | 0x400000;
    }
    if (uVar2 == 0x7f800000) {
      if (uVar1 == 0x7f800000) {
        return 0x7fc00000;
      }
      goto LAB_14001a338;
    }
    if (uVar1 == 0x7f800000) {
      return uVar5;
    }
    if (uVar2 == 0) {
      uVar10 = 0x7fc00000;
      if (uVar1 != 0) {
        uVar10 = uVar5;
      }
      return uVar10;
    }
    if (uVar1 == 0) goto LAB_14001a338;
    if (uVar2 < 0x800000) {
      uVar2 = (int)LZCOUNT(uVar6) + 0x38;
      uVar6 = uVar6 << (ulonglong)(uVar2 & 0x1f);
      iVar8 = 1 - (uVar2 & 0x3f);
    }
    else {
      iVar8 = 0;
    }
    uVar2 = (int)LZCOUNT(uVar10) + 0x38;
    iVar7 = (uVar2 & 0x3f) + iVar8 + -1;
    uVar2 = uVar10 << (ulonglong)(uVar2 & 0x1f);
    if (0x7fffff < uVar1) {
      iVar7 = iVar8;
      uVar2 = uVar10;
    }
    uVar10 = uVar2;
  }
  else {
    iVar7 = 0;
  }
  uVar10 = uVar10 | 0x800000;
  uVar2 = uVar10 * 0x100;
  uVar3 = iVar7 + (uVar3 - uVar4);
  uVar4 = uVar10 * -0x100 + 0x7504f333;
  uVar9 = (-((ulonglong)uVar4 * (ulonglong)uVar2 >> 0x20) & 0xffffffff) * (ulonglong)uVar4 >> 0x1f;
  uVar9 = (uVar9 & 0xffffffff) * (-((uVar9 & 0xffffffff) * (ulonglong)uVar2 >> 0x20) & 0xffffffff)
          >> 0x1f;
  uVar9 = (((uVar9 & 0xffffffff) * (-((uVar9 & 0xffffffff) * (ulonglong)uVar2 >> 0x20) & 0xffffffff)
           >> 0x1f) + 0xfffffffe & 0xffffffff) * (ulonglong)(uVar6 << 1 | 0x1000000);
  uVar4 = (uint)(uVar9 >> 0x20);
  uVar2 = uVar3 - 1;
  iVar8 = uVar6 * 0x1000000 - uVar10 * uVar4;
  if (uVar9 >> 0x38 != 0) {
    uVar2 = uVar3;
    iVar8 = uVar6 * 0x800000 - (uVar4 >> 1) * uVar10;
    uVar4 = uVar4 >> 1;
  }
  if (0x7f < (int)uVar2) {
LAB_14001a338:
    return uVar5 | 0x7f800000;
  }
  uVar6 = iVar8 << 1;
  if (-0x7f < (int)uVar2) {
    uVar5 = uVar4 & 0x7fffff | uVar5;
    if (uVar10 <= uVar6) {
      uVar5 = uVar5 + 1;
    }
    return uVar5 + (uVar2 + 0x7f) * 0x800000;
  }
  if (uVar2 + 0x7f == 0) {
    uVar3 = uVar4 & 0x7fffff;
    if (uVar10 <= uVar6) {
      uVar3 = uVar3 + 1;
    }
    if (uVar3 < 0x800000) goto LAB_14001a438;
    uVar5 = uVar5 | 0x800000;
  }
  else if (0xffffff69 < uVar2) {
LAB_14001a438:
    if (uVar10 <= uVar6) {
      uVar4 = uVar4 + 1;
    }
    return uVar4 >> (ulonglong)(-uVar2 - 0x7e & 0x1f) & 0x7fffff | uVar5;
  }
  return uVar5;
}


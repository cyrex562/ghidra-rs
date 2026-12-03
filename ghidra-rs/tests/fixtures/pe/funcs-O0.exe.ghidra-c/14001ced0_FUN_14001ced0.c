
uint FUN_14001ced0(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  ulonglong uVar8;
  int iVar9;
  ulonglong uVar10;
  
  uVar2 = param_1 >> 0x17 & 0xff;
  uVar7 = param_2 >> 0x17 & 0xff;
  uVar1 = (param_2 ^ param_1) & 0x80000000;
  uVar5 = param_1 & 0x7fffff;
  uVar6 = param_2 & 0x7fffff;
  iVar9 = 0;
  if (uVar7 - 0xff < 0xffffff02 || uVar2 - 0xff < 0xffffff02) {
    uVar4 = param_1 & 0x7fffffff;
    if (0x7f800000 < uVar4) {
      return param_1 | 0x400000;
    }
    uVar3 = param_2 & 0x7fffffff;
    if (0x7f800000 < uVar3) {
      return param_2 | 0x400000;
    }
    if (uVar4 == 0x7f800000) {
      if (uVar3 == 0x7f800000) {
        return 0x7fc00000;
      }
      goto LAB_14001d0cc;
    }
    if (uVar3 == 0x7f800000) {
      return uVar1;
    }
    if (uVar4 == 0) {
      if (uVar3 == 0) {
        return 0x7fc00000;
      }
      return uVar1;
    }
    if (uVar3 == 0) goto LAB_14001d0cc;
    iVar9 = 0;
    if (uVar4 < 0x800000) {
      uVar4 = 0x1f;
      if (uVar5 != 0) {
        for (; uVar5 >> uVar4 == 0; uVar4 = uVar4 - 1) {
        }
      }
      uVar4 = (uVar4 ^ 0x1f) + 0x38 & 0x3f;
      uVar5 = uVar5 << ((byte)uVar4 & 0x1f);
      iVar9 = 1 - uVar4;
    }
    if (uVar3 < 0x800000) {
      uVar4 = 0x1f;
      if (uVar6 != 0) {
        for (; uVar6 >> uVar4 == 0; uVar4 = uVar4 - 1) {
        }
      }
      uVar4 = (uVar4 ^ 0x1f) + 0x38 & 0x3f;
      uVar6 = uVar6 << ((byte)uVar4 & 0x1f);
      iVar9 = iVar9 + uVar4 + -1;
    }
  }
  uVar6 = uVar6 | 0x800000;
  uVar2 = (uVar2 - uVar7) + iVar9;
  uVar10 = (ulonglong)(uVar6 * 0x100);
  uVar8 = (ulonglong)(uVar6 * -0x100 + 0x7504f333);
  uVar8 = (uint)-(int)(uVar8 * uVar10 >> 0x20) * uVar8 >> 0x1f & 0xffffffff;
  uVar8 = (uint)-(int)(uVar8 * uVar10 >> 0x20) * uVar8 >> 0x1f & 0xffffffff;
  uVar10 = (ulonglong)(uVar5 * 2 | 0x1000000) *
           (ulonglong)((int)((uint)-(int)(uVar10 * uVar8 >> 0x20) * uVar8 >> 0x1f) - 2);
  uVar7 = (uint)(uVar10 >> 0x20);
  if (uVar10 >> 0x38 == 0) {
    iVar9 = uVar5 * 0x1000000 - uVar6 * uVar7;
    uVar2 = uVar2 - 1;
  }
  else {
    uVar7 = uVar7 >> 1;
    iVar9 = uVar5 * 0x800000 - uVar7 * uVar6;
  }
  if ((int)uVar2 < 0x80) {
    uVar5 = iVar9 * 2;
    if ((int)uVar2 < -0x7e) {
      if (uVar2 + 0x7f == 0) {
        if (0x7fffff < ((uVar7 & 0x7fffff) + 1) - (uint)(uVar5 < uVar6)) {
          return uVar1 | 0x800000;
        }
      }
      else if (uVar2 < 0xffffff6a) {
        return uVar1;
      }
      uVar1 = (uVar7 + 1) - (uint)(uVar5 < uVar6) >> (0x82U - (char)uVar2 & 0x1f) & 0x7fffff | uVar1
      ;
    }
    else {
      uVar1 = (((uVar7 & 0x7fffff | uVar1) + 1) - (uint)(uVar5 < uVar6)) + (uVar2 + 0x7f) * 0x800000
      ;
    }
    return uVar1;
  }
LAB_14001d0cc:
  return uVar1 | 0x7f800000;
}


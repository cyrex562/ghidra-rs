
uint FUN_0042132c(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  
  uVar1 = param_2 & 0x7fffffff;
  uVar3 = param_1 & 0x7fffffff;
  if ((uVar3 + 0x80800000 < 0x80800000 || uVar3 == 0) || (uVar1 + 0x80800000 < 0x80800001)) {
    if (0x7f800000 < uVar3) {
      return param_1 | 0x400000;
    }
    if (0x7f800000 < uVar1) {
      return param_2 | 0x400000;
    }
    if (uVar3 == 0x7f800000) {
      if ((param_2 ^ param_1) == 0x80000000) {
        param_1 = 0x7fc00000;
      }
      return param_1;
    }
    if (uVar1 == 0x7f800000) {
      return param_2;
    }
    if (uVar3 == 0) {
      if (uVar1 == 0) {
        return param_2 & param_1;
      }
      return param_2;
    }
    if (uVar1 == 0) {
      return param_1;
    }
  }
  uVar4 = param_1;
  uVar2 = param_2;
  if (uVar3 < uVar1) {
    uVar4 = param_2;
    uVar2 = param_1;
  }
  uVar1 = (uVar4 & 0x7fffffff) >> 0x17;
  uVar3 = uVar4 & 0x7fffff;
  uVar5 = (uVar2 & 0x7fffffff) >> 0x17;
  if (uVar1 == 0) {
    uVar6 = LZCOUNT(uVar3) + 0x38U & 0x3f;
    uVar1 = 1 - uVar6;
    uVar3 = uVar3 << uVar6;
  }
  uVar6 = uVar2 & 0x7fffff;
  if (uVar5 == 0) {
    uVar5 = LZCOUNT(uVar2 & 0x7fffff) + 0x38U & 0x3f;
    uVar6 = (uVar2 & 0x7fffff) << uVar5;
    uVar5 = 1 - uVar5;
  }
  uVar6 = uVar6 << 3 | 0x4000000;
  uVar2 = uVar6;
  if (uVar1 == uVar5) {
LAB_00421152:
    uVar3 = uVar3 << 3 | 0x4000000;
    if (-1 < (int)(param_2 ^ param_1)) goto LAB_00421160;
LAB_004211de:
    if (uVar3 == uVar2) {
      return 0;
    }
    uVar3 = uVar3 - uVar2;
    if (uVar3 >> 0x1a == 0) {
      uVar1 = uVar1 - (LZCOUNT(uVar3) - 5U);
      uVar3 = uVar3 << (LZCOUNT(uVar3) - 5U & 0xff);
      goto LAB_0042121a;
    }
  }
  else {
    uVar5 = uVar1 - uVar5;
    if (uVar5 < 0x20) {
      uVar2 = uVar6 >> (uVar5 & 0xff);
      if (uVar6 << (-uVar5 & 0x1f) != 0) {
        uVar2 = uVar2 | 1;
      }
      goto LAB_00421152;
    }
    uVar2 = 1;
    uVar3 = uVar3 << 3 | 0x4000000;
    if (0x7fffffff < (param_2 ^ param_1)) goto LAB_004211de;
LAB_00421160:
    uVar3 = uVar2 + uVar3;
    if ((int)(uVar3 * 0x10) < 0) {
      uVar3 = uVar2 & 1 | uVar3 >> 1;
      uVar1 = uVar1 + 1;
    }
  }
  if (0xfe < (int)uVar1) {
    return uVar4 & 0x80000000 | 0x7f800000;
  }
LAB_0042121a:
  if ((int)uVar1 < 1) {
    uVar1 = uVar4 & 0x80000000 | uVar3 >> (4 - uVar1 & 0xff);
  }
  else {
    uVar1 = uVar4 & 0x80000000 | uVar3 >> 3 & 0x7fffff | uVar1 << 0x17;
    if (4 < (uVar3 & 7)) {
      uVar1 = uVar1 + 1;
    }
    if ((uVar3 & 7) == 4) {
      uVar1 = uVar1 + (uVar1 & 1);
    }
  }
  return uVar1;
}


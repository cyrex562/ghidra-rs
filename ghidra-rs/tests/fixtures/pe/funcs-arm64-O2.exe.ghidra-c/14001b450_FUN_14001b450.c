
uint FUN_14001b450(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  
  uVar3 = param_1 & 0x7fffffff;
  uVar4 = param_2 & 0x7fffffff;
  if ((uVar3 + 0x80800000 < 0x80800001) || (uVar4 + 0x80800000 < 0x80800001)) {
    if (0x7f800000 < uVar3) {
      return param_1 | 0x400000;
    }
    if (0x7f800000 < uVar4) {
      return param_2 | 0x400000;
    }
    if (uVar3 == 0x7f800000) {
      uVar3 = 0x7fc00000;
      if ((param_2 ^ param_1) != 0x80000000) {
        uVar3 = param_1;
      }
      return uVar3;
    }
    if (uVar4 == 0x7f800000) {
      return param_2;
    }
    if (uVar3 == 0) {
      if (uVar4 == 0) {
        return param_2 & param_1;
      }
      return param_2;
    }
    if (uVar4 == 0) {
      return param_1;
    }
  }
  uVar5 = param_1;
  uVar2 = param_2;
  if (uVar4 <= uVar3) {
    uVar5 = param_2;
    uVar2 = param_1;
  }
  uVar3 = uVar2 >> 0x17 & 0xff;
  uVar6 = uVar5 >> 0x17 & 0xff;
  uVar4 = uVar2 & 0x7fffff;
  uVar5 = uVar5 & 0x7fffff;
  if (uVar3 == 0) {
    uVar3 = (int)LZCOUNT(uVar4) + 0x38;
    uVar4 = uVar4 << (ulonglong)(uVar3 & 0x1f);
    uVar3 = 1 - (uVar3 & 0x3f);
    if (uVar6 != 0) goto LAB_14001b4ac;
LAB_14001b534:
    uVar1 = (int)LZCOUNT(uVar5) + 0x38;
    uVar4 = uVar4 << 3;
    uVar6 = uVar3 - (1 - (uVar1 & 0x3f));
    uVar5 = (uVar5 << (ulonglong)(uVar1 & 0x1f)) << 3 | 0x4000000;
    if (uVar6 == 0) goto joined_r0x00014001b58c;
LAB_14001b564:
    if (uVar6 < 0x20) {
      uVar5 = uVar5 >> (ulonglong)(uVar6 & 0x1f) | (uint)(uVar5 << (ulonglong)(-uVar6 & 0x1f) != 0);
      goto joined_r0x00014001b58c;
    }
    uVar5 = 1;
    uVar4 = uVar4 | 0x4000000;
    if (-1 < (int)(param_2 ^ param_1)) goto LAB_14001b4d0;
LAB_14001b590:
    uVar4 = uVar4 - uVar5;
    if (uVar4 == 0) {
      return 0;
    }
    if (uVar4 >> 0x1a == 0) {
      uVar5 = (int)LZCOUNT(uVar4) - 5;
      uVar4 = uVar4 << (ulonglong)(uVar5 & 0x1f);
      uVar3 = uVar3 - uVar5;
      goto LAB_14001b5c8;
    }
  }
  else {
    if (uVar6 == 0) goto LAB_14001b534;
LAB_14001b4ac:
    uVar4 = uVar4 << 3;
    uVar6 = uVar3 - uVar6;
    uVar5 = uVar5 << 3 | 0x4000000;
    if (uVar6 != 0) goto LAB_14001b564;
joined_r0x00014001b58c:
    uVar4 = uVar4 | 0x4000000;
    if ((int)(param_2 ^ param_1) < 0) goto LAB_14001b590;
LAB_14001b4d0:
    uVar4 = uVar5 + uVar4;
    if ((uVar4 >> 0x1b & 1) != 0) {
      uVar3 = uVar3 + 1;
      uVar4 = uVar5 & 1 | uVar4 >> 1;
    }
  }
  if (0xfe < (int)uVar3) {
    return uVar2 & 0x80000000 | 0x7f800000;
  }
LAB_14001b5c8:
  if ((int)uVar3 < 1) {
    uVar3 = uVar4 >> (ulonglong)(4 - uVar3 & 0x1f) | uVar2 & 0x80000000;
  }
  else {
    uVar5 = uVar4 >> 3 & 0x7fffff | uVar3 << 0x17 | uVar2 & 0x80000000;
    if (4 < (uVar4 & 7)) {
      uVar5 = uVar5 + 1;
    }
    uVar3 = uVar5 & 1;
    if ((uVar4 & 7) != 4) {
      uVar3 = 0;
    }
    uVar3 = uVar3 + uVar5;
  }
  return uVar3;
}


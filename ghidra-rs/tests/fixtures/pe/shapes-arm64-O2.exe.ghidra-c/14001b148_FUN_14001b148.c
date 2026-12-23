
uint FUN_14001b148(uint param_1,uint param_2)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar3 = param_1 & 0x7fff;
  uVar4 = param_2 & 0x7fff;
  if (((uVar3 - 0x7c00 & 0xffff) < 0x8401) || ((uVar4 - 0x7c00 & 0xffff) < 0x8401)) {
    if (0x7c00 < uVar3) {
      return param_1 | 0x200;
    }
    if (0x7c00 < uVar4) {
      return param_2 | 0x200;
    }
    if (uVar3 == 0x7c00) {
      uVar3 = 0x7e00;
      if (((param_2 ^ param_1) & 0xffff) != 0x8000) {
        uVar3 = param_1;
      }
      return uVar3;
    }
    if (uVar4 == 0x7c00) {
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
  uVar6 = param_1;
  uVar2 = param_2;
  if (uVar4 <= uVar3) {
    uVar6 = param_2;
    uVar2 = param_1;
  }
  uVar3 = uVar2 >> 10 & 0x1f;
  uVar7 = uVar6 >> 10 & 0x1f;
  uVar4 = uVar2 & 0x3ff;
  uVar6 = uVar6 & 0x3ff;
  if (uVar3 == 0) {
    uVar3 = (int)LZCOUNT(uVar4) + 0xb;
    uVar4 = uVar4 << (ulonglong)(uVar3 & 0x1f);
    uVar3 = 1 - (uVar3 & 0x1f);
  }
  if (uVar7 == 0) {
    uVar7 = (int)LZCOUNT(uVar6) + 0xb;
    uVar6 = uVar6 << (ulonglong)(uVar7 & 0x1f);
    uVar7 = 1 - (uVar7 & 0x1f);
  }
  uVar1 = (ushort)param_2 ^ (ushort)param_1;
  uVar4 = uVar4 << 3;
  uVar7 = uVar3 - uVar7;
  uVar5 = uVar6 << 3 | 0x2000;
  if (uVar7 == 0) {
LAB_14001b1e8:
    if (-1 < (short)uVar1) goto LAB_14001b1f4;
LAB_14001b288:
    if ((uVar4 & 0xffff | 0x2000) == (uVar5 & 0xffff)) {
      return 0;
    }
    uVar4 = (uVar4 | 0x2000) - uVar5;
    if ((uVar4 & 0xe000) == 0) {
      uVar6 = (int)LZCOUNT(uVar4 * 0x10000) - 2;
      uVar4 = uVar4 << (ulonglong)(uVar6 & 0x1f);
      uVar3 = uVar3 - uVar6;
      goto LAB_14001b2cc;
    }
  }
  else {
    if (uVar7 < 0x10) {
      uVar5 = (uVar6 << 3 & 0xffff | 0x2000) >> (ulonglong)(uVar7 & 0x1f) |
              (uint)((uVar5 << (ulonglong)(-uVar7 & 0xf) & 0xffff) != 0);
      goto LAB_14001b1e8;
    }
    uVar5 = 1;
    if ((short)uVar1 < 0) goto LAB_14001b288;
LAB_14001b1f4:
    uVar4 = uVar5 + (uVar4 | 0x2000);
    if ((uVar4 >> 0xe & 1) != 0) {
      uVar3 = uVar3 + 1;
      uVar4 = uVar5 & 1 | (uVar4 & 0xfffe) >> 1;
    }
  }
  if (0x1e < (int)uVar3) {
    return uVar2 & 0xffff8000 | 0x7c00;
  }
LAB_14001b2cc:
  if ((int)uVar3 < 1) {
    uVar3 = (uVar4 & 0xffff) >> (ulonglong)(4 - uVar3 & 0x1f) | uVar2 & 0xffff8000;
  }
  else {
    uVar3 = uVar4 >> 3 & 0x3ff | uVar3 << 10 | uVar2 & 0xffff8000;
    if (4 < (uVar4 & 7)) {
      uVar3 = uVar3 + 1;
    }
    uVar3 = ((uVar4 & 7) == 4 & uVar3) + uVar3;
  }
  return uVar3;
}


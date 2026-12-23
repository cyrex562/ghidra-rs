
uint FUN_0041e848(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  bool bVar10;
  
  uVar2 = 0x7fff;
  uVar8 = (param_2 ^ param_1) & 0xffff8000;
  uVar1 = (param_1 & 0x7fff) >> 10;
  uVar5 = param_2 & 0x3ff;
  uVar4 = uVar1 - 0x1f;
  uVar6 = param_1 & 0x3ff;
  uVar7 = (param_2 & 0x7fff) >> 10;
  bVar10 = 0xffffffe1 < uVar4;
  if (bVar10) {
    uVar2 = 0xffe2;
    uVar4 = uVar7 - 0x1f & 0xffff;
  }
  if (bVar10 && uVar2 <= uVar4) {
    iVar9 = 0;
  }
  else {
    uVar4 = param_1 & 0x7fff;
    if (0x7c00 < uVar4) {
      return param_1 | 0x200;
    }
    uVar2 = param_2 & 0x7fff;
    if (0x7c00 < uVar2) {
      return param_2 | 0x200;
    }
    if (uVar4 == 0x7c00) {
      if (uVar2 == 0) {
        return 0x7e00;
      }
      goto LAB_0041e920;
    }
    if (uVar2 == 0x7c00) {
      if (uVar4 == 0) {
        return 0x7e00;
      }
      goto LAB_0041e920;
    }
    if (uVar4 == 0 || uVar2 == 0) {
      return uVar8;
    }
    if (uVar4 < 0x400) {
      uVar4 = LZCOUNT(uVar6) + 0xbU & 0x1f;
      iVar9 = 1 - uVar4;
      uVar6 = uVar6 << uVar4;
    }
    else {
      iVar9 = 0;
    }
    if (uVar2 < 0x400) {
      uVar4 = LZCOUNT(uVar5) + 0xbU & 0x1f;
      uVar5 = uVar5 << uVar4;
      iVar9 = (iVar9 - uVar4) + 1;
    }
  }
  iVar9 = uVar1 + uVar7 + iVar9;
  uVar4 = ((uVar5 & 0x7ff) << 5 | 0x8000) * (uVar6 & 0xffff | 0x400);
  iVar3 = iVar9 + -0xf;
  uVar2 = uVar4 >> 0x10;
  if ((int)(uVar2 << 0x15) < 0) {
    iVar3 = iVar9 + -0xe;
  }
  else {
    uVar1 = uVar4 & 0xffff;
    uVar4 = uVar4 * 2;
    uVar2 = uVar1 >> 0xf | uVar2 << 1;
  }
  if (iVar3 < 0x1f) {
    if (iVar3 < 1) {
      uVar1 = 1 - iVar3;
      if (0xf < uVar1) {
        return uVar8;
      }
      uVar5 = (uVar2 & 0xffff) >> (uVar1 & 0xff);
      uVar4 = (uint)((uVar4 << (-uVar1 & 0xf) & 0xffff) != 0) |
              (uVar4 & 0xffff) >> (uVar1 & 0xff) | uVar2 << (-uVar1 & 0xf);
    }
    else {
      uVar5 = uVar2 & 0x3ff | iVar3 << 10;
    }
    if (0x8000 < (uVar4 & 0xffff)) {
      uVar5 = uVar5 + 1;
    }
    if ((uVar4 & 0xffff) == 0x8000) {
      uVar5 = uVar5 + (uVar5 & 1);
    }
    return uVar5 | uVar8;
  }
LAB_0041e920:
  return uVar8 | 0x7c00;
}


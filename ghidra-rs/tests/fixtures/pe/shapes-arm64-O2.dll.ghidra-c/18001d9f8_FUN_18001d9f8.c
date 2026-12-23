
uint FUN_18001d9f8(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar5 = -param_1;
  if (-1 < (int)param_1) {
    uVar5 = param_1;
  }
  uVar1 = (int)param_1 >> 0x1f & 0xffff8000;
  uVar4 = (uint)LZCOUNT(uVar5);
  uVar2 = uVar4 ^ 0x1f;
  if (uVar2 < 0xb) {
    uVar5 = uVar5 << (ulonglong)(10 - (uVar2 & 0xf) & 0x1f) ^ 0x400;
  }
  else {
    uVar3 = (param_1 & 0xaaaaaaaa) >> 1 | (param_1 & 0x55555555) << 1;
    uVar3 = (uVar3 & 0xcccccccc) >> 2 | (uVar3 & 0x33333333) << 2;
    uVar3 = (uVar3 & 0xf0f0f0f0) >> 4 | (uVar3 & 0xf0f0f0f) << 4;
    uVar3 = (uVar3 & 0xff00ff00) >> 8 | (uVar3 & 0xff00ff) << 8;
    if (0xf < uVar2) {
      return uVar1 | 0x7c00;
    }
    uVar5 = (uVar5 >> (ulonglong)(0x14 - uVar4 & 0x1f) ^ 0x800) + 1 >> 1 & 0x7fff &
            ((uint)LZCOUNT(uVar3 >> 0x10 | uVar3 << 0x10) == (0x14 - uVar4 & 0x1f) ^ 0xffffffff);
  }
  return uVar5 + (0x2e - uVar4) * 0x400 | uVar1;
}



int FUN_18001c5c4(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar2 = (uint)LZCOUNT(param_1);
  uVar3 = uVar2 ^ 0x1f;
  if (uVar3 < 0xb) {
    uVar3 = param_1 << (ulonglong)(10 - (uVar3 & 0xf) & 0x1f) ^ 0x400;
  }
  else {
    uVar1 = (param_1 & 0xaaaaaaaa) >> 1 | (param_1 & 0x55555555) << 1;
    uVar1 = (uVar1 & 0xcccccccc) >> 2 | (uVar1 & 0x33333333) << 2;
    uVar1 = (uVar1 & 0xf0f0f0f0) >> 4 | (uVar1 & 0xf0f0f0f) << 4;
    uVar1 = (uVar1 & 0xff00ff00) >> 8 | (uVar1 & 0xff00ff) << 8;
    if (0xf < uVar3) {
      return 0x7c00;
    }
    uVar3 = (param_1 >> (ulonglong)(0x14 - uVar2 & 0x1f) ^ 0x800) + 1 >> 1 & 0x7fff &
            ((uint)LZCOUNT(uVar1 >> 0x10 | uVar1 << 0x10) == (0x14 - uVar2 & 0x1f) ^ 0xffffffff);
  }
  return uVar3 + (0x2e - uVar2) * 0x400;
}


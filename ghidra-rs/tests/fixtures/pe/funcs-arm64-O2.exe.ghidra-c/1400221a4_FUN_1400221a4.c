
uint FUN_1400221a4(uint param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = param_1 & 0x7fff;
  if ((uVar1 - 0x400 >> 0xb & 0x1f) < 0xf) {
    uVar2 = uVar1 * 0x2000 + 0x38000000;
  }
  else if (uVar1 >> 10 < 0x1f) {
    uVar2 = 0;
    if (uVar1 != 0) {
      uVar2 = (int)LZCOUNT(uVar1 << 0x10) + 0x1bU & 0x1f;
      uVar2 = uVar1 << (ulonglong)(uVar2 + 0xd & 0x1f) ^ 0x800000 | uVar2 * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar2 = uVar1 << 0xd | 0x7f800000;
  }
  return uVar2 | (param_1 >> 0xf) << 0x1f;
}


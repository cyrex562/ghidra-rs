
uint FUN_100299e0(uint param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = param_1 & 0x7fff;
  if ((uVar1 - 0x400 & 0xffff) >> 0xb < 0xf) {
    uVar1 = uVar1 * 0x2000 + 0x38000000;
  }
  else if (uVar1 < 0x7c00) {
    if (uVar1 == 0) {
      uVar1 = 0;
    }
    else {
      uVar2 = LZCOUNT(uVar1 << 0x10) + 0x1bU & 0x1f;
      uVar1 = uVar1 << uVar2 + 0xd ^ 0x800000 | uVar2 * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar1 = uVar1 << 0xd | 0x7f800000;
  }
  return uVar1 | (param_1 & 0x8000) << 0x10;
}


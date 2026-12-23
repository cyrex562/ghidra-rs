
uint FUN_18001eff8(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = 0;
  if (((param_1 >> 0xf & 1) == 0) && (uVar1 = (param_1 & 0xfc00) >> 10 & 0x1f, 0xe < uVar1)) {
    if (uVar1 != 0x1f) {
      uVar2 = param_1 >> 10 & 0x3f;
      uVar3 = param_1 & 0x3ff | 0x400;
      if (uVar1 < 0x19) {
        return uVar3 >> (ulonglong)(9 - uVar2 & 0xf);
      }
      return uVar3 << (ulonglong)(uVar2 + 7 & 0x1f);
    }
    uVar3 = 0xffffffff;
  }
  return uVar3;
}


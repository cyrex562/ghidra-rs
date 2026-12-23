
ulonglong FUN_180020498(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  
  uVar4 = 0;
  if (((param_1 >> 0xf & 1) == 0) && (uVar2 = (param_1 & 0xfc00) >> 10 & 0x1f, 0xe < uVar2)) {
    if (uVar2 != 0x1f) {
      uVar3 = param_1 >> 10 & 0x3f;
      uVar1 = param_1 & 0x3ff | 0x400;
      if (uVar2 < 0x19) {
        return (ulonglong)(uVar1 >> (ulonglong)(9 - uVar3 & 0xf));
      }
      return (ulonglong)uVar1 << ((ulonglong)(uVar3 + 0x27) & 0x3f);
    }
    uVar4 = 0xffffffffffffffff;
  }
  return uVar4;
}



ulonglong FUN_14001f974(uint param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  
  uVar3 = 0;
  if ((-1 < (int)param_1) && (uVar2 = param_1 >> 0x17 & 0xff, 0x7e < uVar2)) {
    if (0xffffffbf < uVar2 - 0xbf) {
      uVar1 = param_1 & 0x7fffff | 0x800000;
      if (uVar2 < 0x96) {
        return (ulonglong)(uVar1 >> (ulonglong)(0x16 - (param_1 >> 0x17) & 0x1f));
      }
      return (ulonglong)uVar1 << ((ulonglong)((param_1 >> 0x17) + 0x2a) & 0x3f);
    }
    uVar3 = 0xffffffffffffffff;
  }
  return uVar3;
}


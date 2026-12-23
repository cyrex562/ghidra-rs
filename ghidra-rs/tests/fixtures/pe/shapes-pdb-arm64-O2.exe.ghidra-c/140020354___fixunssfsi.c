
uint __fixunssfsi(float param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = 0;
  if ((-1 < (int)param_1) && (uVar1 = (uint)param_1 >> 0x17 & 0xff, 0x7e < uVar1)) {
    if (0xffffffdf < uVar1 - 0x9f) {
      uVar2 = (uint)param_1 & 0x7fffff | 0x800000;
      if (uVar1 < 0x96) {
        return uVar2 >> (ulonglong)(0x16 - ((uint)param_1 >> 0x17) & 0x1f);
      }
      return uVar2 << (ulonglong)(((uint)param_1 >> 0x17) + 10 & 0x1f);
    }
    uVar2 = 0xffffffff;
  }
  return uVar2;
}


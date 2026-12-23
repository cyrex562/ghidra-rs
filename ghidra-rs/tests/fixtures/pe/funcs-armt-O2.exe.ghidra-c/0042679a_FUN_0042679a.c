
uint FUN_0042679a(uint param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = 0;
  if ((-1 < (int)param_1) && (uVar2 = (param_1 & 0x7fffffff) >> 0x17, 0x7e < uVar2)) {
    if (0xffffffdf < uVar2 - 0x9f) {
      uVar1 = param_1 & 0x7fffff | 0x800000;
      if (uVar2 < 0x96) {
        return uVar1 >> (0x16 - (param_1 >> 0x17) & 0x1f);
      }
      return uVar1 << ((param_1 >> 0x17) + 10 & 0x1f);
    }
    uVar1 = 0xffffffff;
  }
  return uVar1;
}


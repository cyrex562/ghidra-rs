
uint FUN_00425250(uint param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = 0;
  if (-1 < (short)param_1) {
    uVar2 = (param_1 & 0x7fff) >> 10;
    if (0xe < uVar2) {
      if (uVar2 != 0x1f) {
        uVar1 = (param_1 & 0xffff) >> 10;
        if (uVar2 < 0x19) {
          return (param_1 & 0x3ff | 0x400) >> (9 - uVar1 & 0xf);
        }
        return (param_1 & 0x3ff | 0x400) << (uVar1 + 7 & 0x1f);
      }
      uVar1 = 0xffffffff;
    }
  }
  return uVar1;
}


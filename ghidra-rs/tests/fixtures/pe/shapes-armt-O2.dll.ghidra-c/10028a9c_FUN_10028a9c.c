
uint FUN_10028a9c(uint param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = (param_1 & 0x7fffffff) >> 0x17;
  if (uVar1 < 0x7f) {
    return 0;
  }
  if (uVar1 - 0x9e < 0xffffffe0 || uVar1 == 0x7e) {
    return (int)param_1 >> 0x1f ^ 0x7fffffff;
  }
  uVar2 = param_1 & 0x7fffff | 0x800000;
  if (uVar1 < 0x96) {
    uVar2 = uVar2 >> (0x16 - (param_1 >> 0x17) & 0x1f);
  }
  else {
    uVar2 = uVar2 << ((param_1 >> 0x17) + 10 & 0x1f);
  }
  if (0x7fffffff < param_1) {
    uVar2 = -uVar2;
  }
  return uVar2;
}


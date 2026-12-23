
uint FUN_100270a2(uint param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = (param_1 & 0x7fff) >> 10;
  if (uVar2 < 0xf) {
    return 0;
  }
  if (uVar2 == 0x1f) {
    return (int)(short)param_1 >> 0xf ^ 0x7fffffff;
  }
  uVar1 = (param_1 & 0xffff) >> 10;
  if (uVar2 < 0x19) {
    uVar2 = (param_1 & 0x3ff | 0x400) >> (9 - uVar1 & 0xf);
  }
  else {
    uVar2 = (param_1 & 0x3ff | 0x400) << (uVar1 + 7 & 0x1f);
  }
  if (0x7fffffff < (uint)(int)(short)param_1) {
    uVar2 = -uVar2;
  }
  return uVar2;
}


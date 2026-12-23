
uint FUN_004288fa(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = (param_2 & 0x7fffffff) >> 0x14;
  if (uVar1 < 0x3ff) {
    return 0;
  }
  if (uVar1 - 0x41e < 0xffffffe0 || uVar1 == 0x3fe) {
    return (int)param_2 >> 0x1f ^ 0x7fffffff;
  }
  uVar3 = param_2 & 0xfffff | 0x100000;
  uVar2 = 0x33 - (param_2 >> 0x14) & 0x3f;
  uVar1 = uVar3 << (0x20 - uVar2 & 0xff) | param_1 >> uVar2;
  if (-1 < (int)(uVar2 - 0x20)) {
    uVar1 = uVar3 >> (uVar2 - 0x20 & 0xff);
  }
  if (0x7fffffff < param_2) {
    uVar1 = -uVar1;
  }
  return uVar1;
}


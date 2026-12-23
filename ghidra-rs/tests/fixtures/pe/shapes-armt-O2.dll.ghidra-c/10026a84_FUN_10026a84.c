
uint FUN_10026a84(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = 0;
  if ((-1 < (int)param_2) && (uVar3 = (param_2 & 0x7fffffff) >> 0x14, 0x3fe < uVar3)) {
    if (0xffffffdf < uVar3 - 0x41f) {
      uVar3 = param_2 & 0xfffff | 0x100000;
      uVar2 = 0x33 - (param_2 >> 0x14) & 0x3f;
      uVar1 = param_1 >> uVar2 | uVar3 << (0x20 - uVar2 & 0xff);
      if (-1 < (int)(uVar2 - 0x20)) {
        uVar1 = uVar3 >> (uVar2 - 0x20 & 0xff);
      }
      return uVar1;
    }
    uVar1 = 0xffffffff;
  }
  return uVar1;
}


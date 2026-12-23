
uint FUN_14001fdac(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = (param_1 & 0xfc00) >> 10 & 0x1f;
  if (uVar3 < 0xf) {
    return 0;
  }
  if (uVar3 == 0x1f) {
    return (int)(short)param_1 >> 0xf ^ 0x7fffffff;
  }
  uVar4 = param_1 >> 10 & 0x3f;
  uVar1 = param_1 & 0x3ff | 0x400;
  uVar2 = uVar1 >> (ulonglong)(9 - uVar4 & 0xf);
  if (0x18 < uVar3) {
    uVar2 = uVar1 << (ulonglong)(uVar4 + 7 & 0x1f);
  }
  uVar3 = -uVar2;
  if (-1 < (short)param_1) {
    uVar3 = uVar2;
  }
  return uVar3;
}


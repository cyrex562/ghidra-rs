
ulonglong FUN_10028dae(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar1 = (param_1 & 0x7fff) >> 10;
  if (uVar1 < 0xf) {
    return 0;
  }
  if (uVar1 == 0x1f) {
    uVar1 = (int)(short)param_1 >> 0xf;
    return CONCAT44(uVar1,~uVar1) ^ 0x7fffffff00000000;
  }
  if (uVar1 < 0x19) {
    uVar4 = 0;
    uVar2 = (param_1 & 0x3ff | 0x400) >> (9 - ((param_1 & 0xffff) >> 10) & 0xf);
  }
  else {
    uVar2 = param_1 & 0x3ff | 0x400;
    uVar1 = uVar1 + 0x27 & 0x3f;
    uVar3 = uVar1 - 0x20;
    uVar4 = uVar2 >> (0x20 - uVar1 & 0xff);
    if (-1 < (int)uVar3) {
      uVar4 = uVar2 << (uVar3 & 0xff);
    }
    uVar2 = uVar2 << uVar1;
    if (-1 < (int)uVar3) {
      uVar2 = 0;
    }
  }
  uVar3 = -(uint)(uVar2 != 0) - uVar4;
  uVar1 = -uVar2;
  if ((uint)(int)(short)param_1 < 0x80000000) {
    uVar3 = uVar4;
    uVar1 = uVar2;
  }
  return CONCAT44(uVar3,uVar1);
}


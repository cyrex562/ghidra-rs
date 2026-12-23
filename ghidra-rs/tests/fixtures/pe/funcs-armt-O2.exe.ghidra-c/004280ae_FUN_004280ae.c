
ulonglong FUN_004280ae(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar2 = (param_2 & 0x7fffffff) >> 0x14;
  if (uVar2 < 0x3ff) {
    return 0;
  }
  if (uVar2 - 0x43e < 0xffffffc0 || uVar2 == 0x3fe) {
    return CONCAT44((int)param_2 >> 0x1f,~((int)param_2 >> 0x1f)) ^ 0x7fffffff00000000;
  }
  uVar1 = param_2 & 0xfffff | 0x100000;
  if (uVar2 < 0x433) {
    uVar2 = 0x33 - (param_2 >> 0x14) & 0x3f;
    uVar3 = uVar1 << (0x20 - uVar2 & 0xff) | param_1 >> uVar2;
    uVar4 = uVar1 >> uVar2;
    if (-1 < (int)(uVar2 - 0x20)) {
      uVar3 = uVar1 >> (uVar2 - 0x20 & 0xff);
      uVar4 = 0;
    }
  }
  else {
    uVar2 = (param_2 >> 0x14) + 0xd & 0x3f;
    uVar4 = param_1 >> (0x20 - uVar2 & 0xff) | uVar1 << uVar2;
    uVar3 = param_1 << uVar2;
    if (-1 < (int)(uVar2 - 0x20)) {
      uVar4 = param_1 << (uVar2 - 0x20 & 0xff);
      uVar3 = 0;
    }
  }
  uVar1 = -(uint)(uVar3 != 0) - uVar4;
  uVar2 = -uVar3;
  if (param_2 < 0x80000000) {
    uVar1 = uVar4;
    uVar2 = uVar3;
  }
  return CONCAT44(uVar1,uVar2);
}


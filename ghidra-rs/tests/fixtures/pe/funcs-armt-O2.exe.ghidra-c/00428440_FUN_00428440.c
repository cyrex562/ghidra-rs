
ulonglong FUN_00428440(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar2 = (param_1 & 0x7fffffff) >> 0x17;
  if (uVar2 < 0x7f) {
    return 0;
  }
  if (uVar2 - 0xbe < 0xffffffc0 || uVar2 == 0x7e) {
    return CONCAT44((int)param_1 >> 0x1f,~((int)param_1 >> 0x1f)) ^ 0x7fffffff00000000;
  }
  uVar1 = param_1 & 0x7fffff | 0x800000;
  if (uVar2 < 0x96) {
    uVar4 = 0;
    uVar3 = uVar1 >> (0x16 - (param_1 >> 0x17) & 0x1f);
  }
  else {
    uVar2 = (param_1 >> 0x17) + 0x2a & 0x3f;
    uVar4 = uVar1 >> (0x20 - uVar2 & 0xff);
    uVar3 = uVar1 << uVar2;
    if (-1 < (int)(uVar2 - 0x20)) {
      uVar4 = uVar1 << (uVar2 - 0x20 & 0xff);
      uVar3 = 0;
    }
  }
  uVar1 = -(uint)(uVar3 != 0) - uVar4;
  uVar2 = -uVar3;
  if (param_1 < 0x80000000) {
    uVar1 = uVar4;
    uVar2 = uVar3;
  }
  return CONCAT44(uVar1,uVar2);
}


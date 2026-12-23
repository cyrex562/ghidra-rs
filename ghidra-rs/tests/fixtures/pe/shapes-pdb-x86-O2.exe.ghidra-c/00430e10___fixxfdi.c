
long64 __cdecl __fixxfdi(float10 param_1)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint local_40 [12];
  
  uVar1 = (int)param_1._8_2_ & 0x7fff;
  if (uVar1 < 0x3fff) {
    uVar1 = 0;
    uVar3 = 0;
  }
  else {
    iVar5 = (int)param_1._8_2_ >> 0x1f;
    if (uVar1 - 0x403e < 0xffffffc1) {
      uVar1 = 0;
      if (-1 < iVar5) {
        uVar1 = 0xffffffff;
      }
      uVar3 = 0x7fffffff;
      if (-1 >= iVar5) {
        uVar3 = 0x80000000;
      }
    }
    else {
      local_40[3] = 0;
      local_40[2] = 0;
      local_40[4] = 0;
      local_40[5] = 0;
      local_40[6] = 0;
      local_40[7] = 0;
      local_40[0] = param_1._0_4_;
      local_40[1] = param_1._4_4_;
      bVar2 = 0x3e - (char)((unkuint10)param_1 >> 0x40);
      uVar3 = (uint)(bVar2 >> 3 & 0xc);
      uVar1 = *(uint *)((int)local_40 + uVar3 + 4);
      uVar6 = *(uint *)((int)local_40 + uVar3) >> (bVar2 & 0x1f) | uVar1 << 0x20 - (bVar2 & 0x1f);
      uVar4 = uVar1 >> (bVar2 & 0x1f) | *(int *)((int)local_40 + uVar3 + 8) << 0x20 - (bVar2 & 0x1f)
      ;
      uVar1 = -uVar6;
      uVar3 = -(uint)(uVar6 != 0) - uVar4;
      if (-1 < iVar5) {
        uVar1 = uVar6;
        uVar3 = uVar4;
      }
    }
  }
  return CONCAT44(uVar3,uVar1);
}


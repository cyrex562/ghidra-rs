
ulong64 __cdecl __fixunsxfdi(float10 param_1)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint local_40 [12];
  
  uVar5 = (int)param_1._8_2_ & 0x7fff;
  if (uVar5 < 0x3fff || ((int)param_1._8_2_ & 0x80000000U) != 0) {
    uVar1 = 0;
    uVar4 = 0;
  }
  else {
    uVar1 = 0xffffffff;
    uVar4 = 0xffffffff;
    if (uVar5 < 0x403f) {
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
      uVar4 = *(uint *)((int)local_40 + uVar3 + 4);
      uVar1 = *(uint *)((int)local_40 + uVar3) >> (bVar2 & 0x1f) | uVar4 << 0x20 - (bVar2 & 0x1f);
      uVar4 = uVar4 >> (bVar2 & 0x1f) | *(int *)((int)local_40 + uVar3 + 8) << 0x20 - (bVar2 & 0x1f)
      ;
      if (uVar5 == 0x403e) {
        uVar1 = param_1._0_4_;
        uVar4 = param_1._4_4_;
      }
    }
  }
  return CONCAT44(uVar4,uVar1);
}


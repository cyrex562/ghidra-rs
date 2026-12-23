
long64 __cdecl __fixtfdi(float16 param_1)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint local_40 [12];
  
  uVar3 = param_1._12_4_ >> 0x10 & 0x7fff;
  uVar1 = 0;
  uVar4 = 0;
  if (0x3ffe < uVar3) {
    if (uVar3 - 0x403e < 0xffffffc1) {
      uVar1 = 0;
      if (-1 < (int)param_1._12_4_) {
        uVar1 = 0xffffffff;
      }
      uVar4 = 0x7fffffff;
      if (-1 >= (int)param_1._12_4_) {
        uVar4 = 0x80000000;
      }
    }
    else {
      local_40[4] = 0;
      local_40[5] = 0;
      local_40[6] = 0;
      local_40[7] = 0;
      local_40[1] = param_1._4_4_;
      local_40[2] = param_1._8_4_;
      local_40[0] = param_1._0_4_;
      bVar2 = 0x6f - SUB161((undefined1  [16])param_1 >> 0x70,0);
      local_40[3] = param_1._12_4_ & 0xffff | 0x10000;
      uVar4 = (uint)(bVar2 >> 3 & 0xc);
      uVar1 = *(uint *)((int)local_40 + uVar4 + 4);
      uVar5 = *(uint *)((int)local_40 + uVar4) >> (bVar2 & 0x1f) | uVar1 << 0x20 - (bVar2 & 0x1f);
      uVar3 = uVar1 >> (bVar2 & 0x1f) | *(int *)((int)local_40 + uVar4 + 8) << 0x20 - (bVar2 & 0x1f)
      ;
      uVar1 = -uVar5;
      uVar4 = -(uint)(uVar5 != 0) - uVar3;
      if (-1 < (int)param_1._12_4_) {
        uVar1 = uVar5;
        uVar4 = uVar3;
      }
    }
  }
  return CONCAT44(uVar4,uVar1);
}


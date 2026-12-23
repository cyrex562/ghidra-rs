
int __cdecl __fixtfsi(float16 param_1)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint local_30 [9];
  
  uVar3 = param_1._12_4_ >> 0x10 & 0x7fff;
  uVar1 = 0;
  if (0x3ffe < uVar3) {
    if (uVar3 - 0x401e < 0xffffffe1) {
      uVar1 = ((int)param_1._12_4_ < 0) + 0x7fffffff;
    }
    else {
      bVar2 = 0x6f - SUB161((undefined1  [16])param_1 >> 0x70,0);
      local_30[4] = 0;
      local_30[5] = 0;
      local_30[6] = 0;
      local_30[7] = 0;
      local_30[0] = param_1._0_4_;
      local_30[1] = param_1._4_4_;
      local_30[2] = param_1._8_4_;
      local_30[3] = param_1._12_4_ & 0xffff | 0x10000;
      uVar1 = (uint)(bVar2 >> 3 & 0xc);
      bVar2 = bVar2 & 0x1f;
      uVar3 = *(uint *)((int)local_30 + uVar1) >> bVar2 |
              *(int *)((int)local_30 + uVar1 + 4) << 0x20 - bVar2;
      uVar1 = -uVar3;
      if (-1 < (int)param_1._12_4_) {
        uVar1 = uVar3;
      }
    }
  }
  return uVar1;
}


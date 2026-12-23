
ulong64 __cdecl __fixunstfdi(float16 param_1)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint local_40 [12];
  
  uVar4 = param_1._12_4_ >> 0x10 & 0x7fff;
  uVar1 = 0;
  uVar3 = 0;
  if (0x3ffe < uVar4 && -1 < (int)param_1._12_4_) {
    uVar1 = 0xffffffff;
    uVar3 = 0xffffffff;
    if (0xffffffbf < uVar4 - 0x403f) {
      local_40[4] = 0;
      local_40[5] = 0;
      local_40[6] = 0;
      local_40[7] = 0;
      local_40[3] = param_1._12_4_ & 0xffff | 0x10000;
      bVar2 = 0x6f - SUB161((undefined1  [16])param_1 >> 0x70,0);
      local_40[0] = param_1._0_4_;
      local_40[1] = param_1._4_4_;
      local_40[2] = param_1._8_4_;
      uVar4 = (uint)(bVar2 >> 3 & 0xc);
      uVar3 = *(uint *)((int)local_40 + uVar4 + 4);
      uVar1 = *(uint *)((int)local_40 + uVar4) >> (bVar2 & 0x1f) | uVar3 << 0x20 - (bVar2 & 0x1f);
      uVar3 = uVar3 >> (bVar2 & 0x1f) | *(int *)((int)local_40 + uVar4 + 8) << 0x20 - (bVar2 & 0x1f)
      ;
    }
  }
  return CONCAT44(uVar3,uVar1);
}


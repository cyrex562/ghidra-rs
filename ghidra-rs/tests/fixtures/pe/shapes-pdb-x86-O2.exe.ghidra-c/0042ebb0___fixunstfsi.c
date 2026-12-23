
uint __cdecl __fixunstfsi(float16 param_1)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint local_40 [12];
  
  uVar3 = param_1._12_4_ >> 0x10 & 0x7fff;
  uVar1 = 0;
  if ((0x3ffe < uVar3 && -1 < (int)param_1._12_4_) &&
     (uVar1 = 0xffffffff, 0xffffffdf < uVar3 - 0x401f)) {
    local_40[4] = 0;
    local_40[5] = 0;
    local_40[6] = 0;
    local_40[7] = 0;
    local_40[3] = param_1._12_4_ & 0xffff | 0x10000;
    bVar2 = 0x6f - SUB161((undefined1  [16])param_1 >> 0x70,0);
    local_40[0] = param_1._0_4_;
    local_40[1] = param_1._4_4_;
    local_40[2] = param_1._8_4_;
    uVar1 = (uint)(bVar2 >> 3 & 0xc);
    bVar2 = bVar2 & 0x1f;
    uVar1 = *(uint *)((int)local_40 + uVar1) >> bVar2 |
            *(int *)((int)local_40 + uVar1 + 4) << 0x20 - bVar2;
  }
  return uVar1;
}


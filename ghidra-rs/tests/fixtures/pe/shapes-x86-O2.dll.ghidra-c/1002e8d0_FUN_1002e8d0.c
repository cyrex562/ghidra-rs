
uint __cdecl FUN_1002e8d0(uint param_1,undefined4 param_2,undefined4 param_3,uint param_4)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint local_40 [12];
  
  uVar3 = param_4 >> 0x10 & 0x7fff;
  uVar1 = 0;
  if ((0x3ffe < uVar3 && -1 < (int)param_4) && (uVar1 = 0xffffffff, 0xffffffdf < uVar3 - 0x401f)) {
    local_40[4] = 0;
    local_40[5] = 0;
    local_40[6] = 0;
    local_40[7] = 0;
    local_40[3] = param_4 & 0xffff | 0x10000;
    bVar2 = 0x6f - (char)(param_4 >> 0x10);
    local_40[0] = param_1;
    local_40[1] = param_2;
    local_40[2] = param_3;
    uVar1 = (uint)(bVar2 >> 3 & 0xc);
    bVar2 = bVar2 & 0x1f;
    uVar1 = *(uint *)((int)local_40 + uVar1) >> bVar2 |
            *(int *)((int)local_40 + uVar1 + 4) << 0x20 - bVar2;
  }
  return uVar1;
}


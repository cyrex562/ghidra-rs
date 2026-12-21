
uint __cdecl FUN_10030560(uint param_1,undefined4 param_2,undefined4 param_3,uint param_4)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint local_30 [9];
  
  uVar3 = param_4 >> 0x10 & 0x7fff;
  uVar1 = 0;
  if (0x3ffe < uVar3) {
    if (uVar3 - 0x401e < 0xffffffe1) {
      uVar1 = ((int)param_4 < 0) + 0x7fffffff;
    }
    else {
      bVar2 = 0x6f - (char)(param_4 >> 0x10);
      local_30[4] = 0;
      local_30[5] = 0;
      local_30[6] = 0;
      local_30[7] = 0;
      local_30[0] = param_1;
      local_30[1] = param_2;
      local_30[2] = param_3;
      local_30[3] = param_4 & 0xffff | 0x10000;
      uVar1 = (uint)(bVar2 >> 3 & 0xc);
      bVar2 = bVar2 & 0x1f;
      uVar3 = *(uint *)((int)local_30 + uVar1) >> bVar2 |
              *(int *)((int)local_30 + uVar1 + 4) << 0x20 - bVar2;
      uVar1 = -uVar3;
      if (-1 < (int)param_4) {
        uVar1 = uVar3;
      }
    }
  }
  return uVar1;
}


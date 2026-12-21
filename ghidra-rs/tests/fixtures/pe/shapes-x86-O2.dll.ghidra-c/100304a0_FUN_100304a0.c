
undefined8 __cdecl FUN_100304a0(uint param_1,undefined4 param_2,undefined4 param_3,uint param_4)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint local_40 [12];
  
  uVar3 = param_4 >> 0x10 & 0x7fff;
  uVar1 = 0;
  uVar4 = 0;
  if (0x3ffe < uVar3) {
    if (uVar3 - 0x403e < 0xffffffc1) {
      uVar1 = 0;
      if (-1 < (int)param_4) {
        uVar1 = 0xffffffff;
      }
      uVar4 = 0x7fffffff;
      if (-1 >= (int)param_4) {
        uVar4 = 0x80000000;
      }
    }
    else {
      local_40[4] = 0;
      local_40[5] = 0;
      local_40[6] = 0;
      local_40[7] = 0;
      local_40[1] = param_2;
      local_40[2] = param_3;
      local_40[0] = param_1;
      bVar2 = 0x6f - (char)(param_4 >> 0x10);
      local_40[3] = param_4 & 0xffff | 0x10000;
      uVar4 = (uint)(bVar2 >> 3 & 0xc);
      uVar1 = *(uint *)((int)local_40 + uVar4 + 4);
      uVar5 = *(uint *)((int)local_40 + uVar4) >> (bVar2 & 0x1f) | uVar1 << 0x20 - (bVar2 & 0x1f);
      uVar3 = uVar1 >> (bVar2 & 0x1f) | *(int *)((int)local_40 + uVar4 + 8) << 0x20 - (bVar2 & 0x1f)
      ;
      uVar1 = -uVar5;
      uVar4 = -(uint)(uVar5 != 0) - uVar3;
      if (-1 < (int)param_4) {
        uVar1 = uVar5;
        uVar4 = uVar3;
      }
    }
  }
  return CONCAT44(uVar4,uVar1);
}


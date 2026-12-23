
uint FUN_00426862(uint param_1,undefined4 param_2,ushort param_3)

{
  uint uVar1;
  uint uVar2;
  uint local_28 [8];
  
  uVar2 = 0;
  if ((-1 < (short)param_3) && (0x3ffe < (param_3 & 0x7fff))) {
    if ((param_3 & 0x7fff) < 0x401f) {
      local_28[0] = param_1;
      local_28[1] = param_2;
      local_28[2] = 0;
      uVar2 = 0x3e - (int)(short)param_3;
      local_28[7] = 0;
      uVar1 = (uVar2 & 0x7f) >> 5;
      local_28[5] = 0;
      local_28[6] = 0;
      local_28[3] = 0;
      local_28[4] = 0;
      uVar2 = uVar2 & 0x1f;
      uVar2 = local_28[uVar1] >> uVar2 | (local_28[uVar1 + 1] << 1) << (uVar2 ^ 0x1f);
    }
    else {
      uVar2 = 0xffffffff;
    }
  }
  return uVar2;
}



uint FUN_0042845a(uint param_1,undefined4 param_2,ushort param_3)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint local_28 [8];
  
  if ((param_3 & 0x7fff) < 0x3fff) {
    uVar1 = 0;
  }
  else {
    uVar3 = (uint)(short)param_3;
    if ((param_3 & 0x7fff) < 0x401e) {
      local_28[0] = param_1;
      local_28[1] = param_2;
      local_28[2] = 0;
      local_28[7] = 0;
      uVar2 = (0x3e - uVar3 & 0x7f) >> 5;
      local_28[5] = 0;
      local_28[6] = 0;
      local_28[3] = 0;
      local_28[4] = 0;
      uVar1 = 0x3e - uVar3 & 0x1f;
      uVar1 = (local_28[uVar2 + 1] << 1) << (uVar1 ^ 0x1f) | local_28[uVar2] >> uVar1;
      if (0x7fffffff < uVar3) {
        uVar1 = -uVar1;
      }
    }
    else {
      uVar1 = (int)uVar3 >> 0xf ^ 0x7fffffff;
    }
  }
  return uVar1;
}


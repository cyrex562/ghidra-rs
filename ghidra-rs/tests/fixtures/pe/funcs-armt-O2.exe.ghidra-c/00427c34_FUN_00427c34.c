
undefined8 FUN_00427c34(uint param_1,undefined4 param_2,ushort param_3)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint local_30 [8];
  
  if ((param_3 & 0x7fff) < 0x3fff) {
    uVar1 = 0;
    uVar2 = 0;
  }
  else if ((param_3 & 0x7fff) < 0x403e) {
    local_30[0] = param_1;
    local_30[1] = param_2;
    local_30[2] = 0;
    uVar1 = 0x3e - (int)(short)param_3;
    local_30[7] = 0;
    uVar2 = (uVar1 & 0x7f) >> 5;
    local_30[5] = 0;
    local_30[6] = 0;
    local_30[3] = 0;
    local_30[4] = 0;
    uVar1 = uVar1 & 0x1f;
    uVar4 = (local_30[uVar2 + 2] << 1) << (uVar1 ^ 0x1f) | local_30[uVar2 + 1] >> uVar1;
    uVar3 = local_30[uVar2] >> uVar1 | (local_30[uVar2 + 1] << 1) << (uVar1 ^ 0x1f);
    uVar1 = -uVar3;
    uVar2 = -(uint)(uVar3 != 0) - uVar4;
    if ((uint)(int)(short)param_3 < 0x80000000) {
      uVar1 = uVar3;
      uVar2 = uVar4;
    }
  }
  else {
    uVar2 = (int)(short)param_3 >> 0xf;
    uVar1 = ~uVar2;
    uVar2 = uVar2 ^ 0x7fffffff;
  }
  return CONCAT44(uVar2,uVar1);
}


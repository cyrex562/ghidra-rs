
undefined8 FUN_00426042(uint param_1,uint param_2,uint param_3)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint local_28 [8];
  
  uVar4 = 0;
  if ((short)param_3 < 0) {
    uVar3 = 0;
  }
  else {
    uVar2 = param_3 & 0x7fff;
    uVar3 = 0;
    if (0x3ffe < uVar2) {
      if (uVar2 - 0x3fff < 0x40) {
        if (uVar2 - 0x3fff == 0x3f) {
          uVar3 = param_2;
          uVar4 = param_1;
        }
        else {
          local_28[0] = param_1;
          local_28[1] = param_2;
          local_28[2] = 0;
          local_28[7] = 0;
          uVar1 = (0x3e - uVar2 & 0x7f) >> 5;
          local_28[5] = 0;
          local_28[6] = 0;
          local_28[3] = 0;
          local_28[4] = 0;
          uVar4 = 0x3e - uVar2 & 0x1f;
          uVar3 = (local_28[uVar1 + 2] << 1) << (uVar4 ^ 0x1f) | local_28[uVar1 + 1] >> uVar4;
          uVar4 = local_28[uVar1] >> uVar4 | (local_28[uVar1 + 1] << 1) << (uVar4 ^ 0x1f);
        }
      }
      else {
        uVar3 = 0xffffffff;
        uVar4 = 0xffffffff;
      }
    }
  }
  return CONCAT44(uVar3,uVar4);
}


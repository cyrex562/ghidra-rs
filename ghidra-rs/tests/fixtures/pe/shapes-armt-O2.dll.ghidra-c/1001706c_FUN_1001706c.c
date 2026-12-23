
uint FUN_1001706c(uint param_1)

{
  float extraout_r0;
  float extraout_r0_00;
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = (param_1 & 0x7fff) >> 10;
  if (uVar1 < 0x19) {
    uVar2 = (uint)(short)param_1;
    if (uVar1 < 0xf) {
      FUN_100299e0(param_1);
      FUN_10028e38((uint)(extraout_r0_00 + INFINITY));
      if ((int)uVar2 < 0) {
        param_1 = 0x8000;
      }
      else if (uVar2 != 0) {
        param_1 = 0x3c00;
      }
    }
    else {
      uVar1 = -1 << (9 - ((param_1 & 0xffff) >> 10) & 0xf);
      uVar3 = ~uVar1;
      if ((uVar3 & uVar2) != 0) {
        FUN_100299e0(param_1);
        FUN_10028e38((uint)(extraout_r0 + INFINITY));
        if (-1 < (int)uVar2) {
          uVar2 = uVar2 + uVar3;
        }
        param_1 = uVar2 & uVar1;
      }
    }
  }
  return param_1;
}


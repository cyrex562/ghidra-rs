
uint FUN_1001d32c(uint param_1,uint param_2)

{
  uint extraout_r0;
  float extraout_r0_00;
  uint extraout_r0_01;
  float extraout_r0_02;
  uint extraout_r0_03;
  float extraout_r0_04;
  uint extraout_r0_05;
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar2 = param_1;
  if ((param_2 & 1) == 0) {
    uVar2 = 0x3c00;
  }
  if (2 < param_2 + 1) {
    uVar1 = param_2;
    do {
      FUN_100299e0(param_1);
      uVar3 = FUN_100299e0(extraout_r0);
      uVar3 = FUN_10028e38(uVar3);
      FUN_100299e0(uVar3);
      FUN_10028e38((uint)(extraout_r0_00 * extraout_r0_02));
      uVar1 = (int)uVar1 / 2;
      if ((uVar1 & 1) != 0) {
        uVar2 = extraout_r0_03;
      }
      param_1 = extraout_r0_01;
    } while (2 < uVar1 + 1);
  }
  FUN_100299e0(param_1);
  FUN_10028e38((uint)(1.0 / extraout_r0_04));
  uVar1 = extraout_r0_05;
  if (-1 < (int)param_2) {
    uVar1 = uVar2;
  }
  return uVar1;
}


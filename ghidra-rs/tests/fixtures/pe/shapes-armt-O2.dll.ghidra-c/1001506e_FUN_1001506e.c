
uint FUN_1001506e(uint param_1,uint param_2)

{
  float extraout_r0;
  float extraout_r0_00;
  float extraout_r0_01;
  float extraout_r0_02;
  uint uVar1;
  
  FUN_100299e0(param_1);
  if (!NAN(extraout_r0)) {
    FUN_100299e0((uint)extraout_r0);
    if (NAN(extraout_r0_00)) {
      param_2 = param_1;
    }
    else if ((short)((ushort)param_2 ^ (ushort)param_1) < 0) {
      if (-1 < (short)(ushort)param_1) {
        param_2 = param_1;
      }
    }
    else {
      uVar1 = FUN_100299e0((uint)extraout_r0_00);
      FUN_100299e0(uVar1);
      if (extraout_r0_02 < extraout_r0_01) {
        param_1 = param_2;
      }
      param_2 = param_1;
    }
  }
  return param_2;
}


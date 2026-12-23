
float ceilf(float param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    if (uVar2 < 0x7f) {
      if ((int)param_1 < 0) {
        param_1 = -0.0;
      }
      else if (param_1 != 0.0) {
        param_1 = 1.0;
      }
    }
    else {
      uVar2 = -1 << (ulonglong)(0x16 - ((uint)param_1 >> 0x17) & 0x1f);
      if (((uint)param_1 & (uVar2 ^ 0xffffffff)) != 0) {
        uVar1 = 0;
        if (-1 < (int)param_1) {
          uVar1 = ~uVar2;
        }
        param_1 = (float)(uVar1 + (int)param_1 & uVar2);
      }
    }
  }
  return param_1;
}


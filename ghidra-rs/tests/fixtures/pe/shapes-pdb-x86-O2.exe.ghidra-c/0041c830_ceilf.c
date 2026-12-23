
float __cdecl ceilf(float param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar1 < 0x96) {
    if (uVar1 < 0x7f) {
      if ((int)param_1 < 0) {
        param_1 = -0.0;
      }
      else if (param_1 != 0.0) {
        param_1 = 1.0;
      }
    }
    else {
      uVar2 = -1 << (0x16U - (char)((uint)param_1 >> 0x17) & 0x1f);
      uVar1 = ~uVar2;
      if ((uVar1 & (uint)param_1) != 0) {
        if ((int)param_1 < 0) {
          uVar1 = 0;
        }
        param_1 = (float)(uVar1 + (int)param_1 & uVar2);
      }
    }
  }
  return param_1;
}


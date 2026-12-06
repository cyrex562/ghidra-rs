
ulonglong FUN_1400174d0(uint param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  undefined1 in_register_00001204 [12];
  undefined1 auVar4 [16];
  
  auVar4._4_12_ = in_register_00001204;
  auVar4._0_4_ = param_1;
  uVar3 = auVar4._0_8_;
  uVar1 = param_1 >> 0x17 & 0xff;
  if (uVar1 < 0x96) {
    if (uVar1 < 0x7f) {
      if ((int)param_1 < 0) {
        return 0x80000000;
      }
      if (param_1 != 0) {
        return 0x3f800000;
      }
    }
    else {
      uVar2 = -1 << (0x16U - (char)(param_1 >> 0x17) & 0x1f);
      uVar1 = ~uVar2;
      if ((uVar1 & param_1) != 0) {
        if ((int)param_1 < 0) {
          uVar1 = 0;
        }
        uVar3 = (ulonglong)(uVar1 + param_1 & uVar2);
      }
    }
  }
  return uVar3;
}


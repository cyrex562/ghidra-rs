
ulonglong FUN_140014310(ulonglong param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = (uint)param_1;
  uVar2 = uVar3 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    if (uVar2 < 0x7f) {
      if ((int)uVar3 < 0) {
        param_1 = 0x8000000080000000;
      }
      else {
        param_1 = param_1 & 0xffffffff;
        if (uVar3 != 0) {
          param_1 = 0x3f800000;
        }
      }
    }
    else {
      uVar2 = -1 << (ulonglong)(0x16 - (uVar3 >> 0x17) & 0x1f);
      if ((uVar3 & (uVar2 ^ 0xffffffff)) != 0) {
        uVar1 = 0;
        if (-1 < (int)uVar3) {
          uVar1 = ~uVar2;
        }
        param_1 = (ulonglong)(uVar1 + uVar3 & uVar2);
      }
    }
  }
  return param_1;
}


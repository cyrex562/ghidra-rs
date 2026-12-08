
undefined4 FUN_1400020e0(int param_1)

{
  undefined4 uVar1;
  
  if (0x101 < param_1) {
    if (param_1 == 1000) {
      return 3;
    }
    if (param_1 == 0x1000) {
      return 4;
    }
    uVar1 = 5;
    if (param_1 != 0x10000) {
      uVar1 = 0xffffffff;
    }
    return uVar1;
  }
  if (param_1 == 0x101) {
    return 2;
  }
  if (param_1 == -7) {
    return 6;
  }
  if (param_1 == 3) {
    return 0x1e;
  }
  uVar1 = 0xffffffff;
  if (param_1 == 100) {
    uVar1 = 1;
  }
  return uVar1;
}


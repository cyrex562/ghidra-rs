
undefined8 FUN_140001610(int param_1)

{
  if (param_1 < 0x101) {
    if (param_1 == -7) {
      return 6;
    }
    if (param_1 == 3) {
      return 0x1e;
    }
    if (param_1 == 100) {
      return 1;
    }
  }
  else if (param_1 < 0x1000) {
    if (param_1 == 0x101) {
      return 2;
    }
    if (param_1 == 1000) {
      return 3;
    }
  }
  else {
    if (param_1 == 0x1000) {
      return 4;
    }
    if (param_1 == 0x10000) {
      return 5;
    }
  }
  return 0xffffffff;
}


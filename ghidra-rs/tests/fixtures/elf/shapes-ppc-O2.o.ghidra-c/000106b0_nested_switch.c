
uint nested_switch(int param_1,uint param_2)

{
  if (param_1 < 2) {
    if (param_1 == 0) {
      return param_2;
    }
    if (param_1 == 1) {
      if (param_2 < 3) {
        return param_2 + 10;
      }
      return 0x13;
    }
  }
  else {
    if (param_1 == 2) {
      return param_2 << 1;
    }
    if (param_1 == 3) {
      return param_2 + 0x1e;
    }
    if (param_1 == 5) {
      return param_2 - 5;
    }
  }
  return 0xffffffff;
}


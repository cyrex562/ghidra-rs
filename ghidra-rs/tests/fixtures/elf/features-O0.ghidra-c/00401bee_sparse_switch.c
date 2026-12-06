
undefined8 sparse_switch(int param_1)

{
  if (param_1 == 0x10000) {
    return 5;
  }
  if (param_1 < 0x10001) {
    if (param_1 == 0x1000) {
      return 4;
    }
    if (param_1 < 0x1001) {
      if (param_1 == 1000) {
        return 3;
      }
      if (param_1 < 0x3e9) {
        if (param_1 == 0x101) {
          return 2;
        }
        if (param_1 < 0x102) {
          if (param_1 == 100) {
            return 1;
          }
          if (param_1 < 0x65) {
            if (param_1 == -7) {
              return 6;
            }
            if (param_1 == 3) {
              return 0x1e;
            }
          }
        }
      }
    }
  }
  return 0xffffffff;
}



undefined8 classify(int param_1)

{
  if (param_1 == 6) {
    return 0x4c;
  }
  if (param_1 < 7) {
    if (param_1 == 5) {
      return 0x41;
    }
    if (param_1 < 6) {
      if (param_1 == 4) {
        return 0x36;
      }
      if (param_1 < 5) {
        if (param_1 == 3) {
          return 0x2b;
        }
        if (param_1 < 4) {
          if (param_1 == 2) {
            return 0x20;
          }
          if (param_1 < 3) {
            if (param_1 == 0) {
              return 10;
            }
            if (param_1 == 1) {
              return 0x15;
            }
          }
        }
      }
    }
  }
  return 0xffffffff;
}


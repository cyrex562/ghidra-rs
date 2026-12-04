
int nested_switch(int param_1,int param_2)

{
  if (param_1 == 5) {
    return param_2 + -5;
  }
  if (param_1 < 6) {
    if (param_1 == 3) {
      return param_2 + 0x1e;
    }
    if (param_1 < 4) {
      if (param_1 == 2) {
        return param_2 * 2;
      }
      if (param_1 < 3) {
        if (param_1 == 0) {
          return param_2;
        }
        if (param_1 == 1) {
          if (param_2 == 2) {
            return 0xc;
          }
          if (param_2 < 3) {
            if (param_2 == 0) {
              return 10;
            }
            if (param_2 == 1) {
              return 0xb;
            }
          }
          return 0x13;
        }
      }
    }
  }
  return -1;
}



int nested_switch(int a,int b)

{
  int b_local;
  int a_local;
  
  if (a == 5) {
    return b + -5;
  }
  if (a < 6) {
    if (a == 3) {
      return b + 0x1e;
    }
    if (a < 4) {
      if (a == 2) {
        return b * 2;
      }
      if (a < 3) {
        if (a == 0) {
          return b;
        }
        if (a == 1) {
          if (b == 2) {
            return 0xc;
          }
          if (b < 3) {
            if (b == 0) {
              return 10;
            }
            if (b == 1) {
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


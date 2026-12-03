
int classify(int n)

{
  int n_local;
  
  if (n == 6) {
    return 0x4c;
  }
  if (n < 7) {
    if (n == 5) {
      return 0x41;
    }
    if (n < 6) {
      if (n == 4) {
        return 0x36;
      }
      if (n < 5) {
        if (n == 3) {
          return 0x2b;
        }
        if (n < 4) {
          if (n == 2) {
            return 0x20;
          }
          if (n < 3) {
            if (n == 0) {
              return 10;
            }
            if (n == 1) {
              return 0x15;
            }
          }
        }
      }
    }
  }
  return -1;
}


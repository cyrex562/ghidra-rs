
int nested_switch(int a,int b)

{
  int iVar1;
  
  if (a < 2) {
    if (a == 0) {
      return b;
    }
    if (a == 1) {
      iVar1 = b + 10;
      if (2 < (uint)b) {
        iVar1 = 0x13;
      }
      return iVar1;
    }
  }
  else {
    if (a == 2) {
      return b << 1;
    }
    if (a == 3) {
      return b + 0x1e;
    }
    if (a == 5) {
      return b + -5;
    }
  }
  return -1;
}


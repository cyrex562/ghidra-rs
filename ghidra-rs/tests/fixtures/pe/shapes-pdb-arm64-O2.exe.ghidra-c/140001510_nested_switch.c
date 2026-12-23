
int nested_switch(int param_1,int param_2)

{
  int iVar1;
  
  if (param_1 < 2) {
    if (param_1 == 0) {
      return param_2;
    }
    if (param_1 == 1) {
      iVar1 = param_2 + 10;
      if (2 < (uint)param_2) {
        iVar1 = 0x13;
      }
      return iVar1;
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
      return param_2 + -5;
    }
  }
  return -1;
}


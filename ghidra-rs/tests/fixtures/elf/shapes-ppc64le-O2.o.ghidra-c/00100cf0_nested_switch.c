
long nested_switch(int param_1,uint param_2)

{
  int iVar1;
  
  if (param_1 < 2) {
    if (param_1 == 0) goto LAB_00100d5c;
    if (param_1 == 1) {
      iVar1 = 0x13;
      if (param_2 < 3) {
        iVar1 = param_2 + 10;
      }
      return (long)iVar1;
    }
  }
  else {
    if (param_1 == 2) {
      return (long)(int)(param_2 << 1);
    }
    if (param_1 == 3) {
      return (long)(int)(param_2 + 0x1e);
    }
    if (param_1 == 5) {
      return (long)(int)(param_2 - 5);
    }
  }
  param_2 = 0xffffffff;
LAB_00100d5c:
  return (long)(int)param_2;
}


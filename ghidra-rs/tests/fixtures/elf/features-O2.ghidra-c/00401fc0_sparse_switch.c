
int sparse_switch(int param_1)

{
  int iVar1;
  
  if (param_1 == 0x101) {
    iVar1 = 2;
  }
  else if (param_1 < 0x102) {
    iVar1 = 0x1e;
    if ((param_1 != 3) && (iVar1 = 1, param_1 != 100)) {
      iVar1 = -1;
      if (param_1 == -7) {
        iVar1 = 6;
      }
      return iVar1;
    }
  }
  else {
    iVar1 = 4;
    if ((param_1 != 0x1000) && (iVar1 = 5, param_1 != 0x10000)) {
      return (uint)(param_1 == 1000) * 4 + -1;
    }
  }
  return iVar1;
}


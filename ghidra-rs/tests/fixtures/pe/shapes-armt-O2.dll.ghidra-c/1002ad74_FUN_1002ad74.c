
int FUN_1002ad74(uint param_1,int param_2)

{
  int iVar1;
  
  if (param_1 == 0) {
    return 0;
  }
  iVar1 = 0;
  do {
    if ((param_1 & 1) != 0) {
      iVar1 = iVar1 + param_2;
    }
    param_2 = param_2 << 1;
    param_1 = param_1 >> 1;
  } while (param_1 != 0);
  return iVar1;
}


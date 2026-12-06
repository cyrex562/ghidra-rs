
long ackermann(int param_1,int param_2)

{
  int iVar1;
  int iVar2;
  
  if (param_1 == 0) {
    return (long)(param_2 + 1);
  }
  do {
    iVar1 = param_1 + -1;
    if (param_2 == 0) {
      if (iVar1 == 0) {
        return 2;
      }
      param_2 = 1;
      iVar2 = param_1 + -2;
    }
    else {
      iVar2 = iVar1;
      iVar1 = param_1;
    }
    param_1 = iVar2;
    param_2 = ackermann(iVar1,param_2 + -1);
  } while (param_1 != 0);
  return (long)(param_2 + 1);
}


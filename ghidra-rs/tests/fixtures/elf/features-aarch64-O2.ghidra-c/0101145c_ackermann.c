
long ackermann(int param_1,int param_2)

{
  int iVar1;
  
  for (; iVar1 = param_2, param_1 != 0; param_1 = param_1 + -1) {
    while (iVar1 == 0) {
      iVar1 = 1;
      param_2 = 1;
      param_1 = param_1 + -1;
      if (param_1 == 0) goto LAB_0101149c;
    }
    param_2 = ackermann(param_1,iVar1 + -1);
  }
LAB_0101149c:
  return (long)(param_2 + 1);
}


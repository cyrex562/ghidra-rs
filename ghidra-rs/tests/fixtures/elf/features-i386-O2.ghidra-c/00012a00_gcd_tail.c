
int gcd_tail(int param_1,int param_2,int param_3)

{
  int iVar1;
  int iVar2;
  
  iVar1 = param_1;
  iVar2 = param_2;
  if (param_2 != 0) {
    do {
      param_1 = iVar2;
      iVar2 = iVar1 % param_1;
      param_3 = param_3 + 1;
      iVar1 = param_1;
    } while (iVar2 != 0);
  }
  g_depth = param_3;
  return param_1;
}


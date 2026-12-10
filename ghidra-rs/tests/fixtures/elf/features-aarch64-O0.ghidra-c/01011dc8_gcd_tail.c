
int gcd_tail(int param_1,int param_2,int param_3)

{
  int iVar1;
  int local_20;
  
  g_depth = param_3;
  if (param_2 == 0) {
    local_20 = param_1;
  }
  else {
    iVar1 = 0;
    if (param_2 != 0) {
      iVar1 = param_1 / param_2;
    }
    local_20 = gcd_tail(param_2,param_1 - iVar1 * param_2,param_3 + 1);
  }
  return local_20;
}


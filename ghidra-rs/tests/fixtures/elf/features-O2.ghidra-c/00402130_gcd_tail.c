
void gcd_tail(int param_1,int param_2,int param_3)

{
  int iVar1;
  
  if (param_2 != 0) {
    while( true ) {
      param_3 = param_3 + 1;
      iVar1 = param_1 % param_2;
      if (iVar1 == 0) break;
      param_1 = param_2;
      param_2 = iVar1;
    }
  }
  g_depth = param_3;
  return;
}


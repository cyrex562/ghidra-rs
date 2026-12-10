
void gcd_tail(int param_1,int param_2,int param_3)

{
  int iVar1;
  int iVar2;
  
  while (iVar2 = param_2, iVar2 != 0) {
    param_3 = param_3 + 1;
    iVar1 = 0;
    if (iVar2 != 0) {
      iVar1 = param_1 / iVar2;
    }
    param_2 = param_1 - iVar1 * iVar2;
    param_1 = iVar2;
  }
  g_depth = param_3;
  return;
}



int fact(int param_1)

{
  int iVar1;
  
  if (param_1 < 2) {
    iVar1 = 1;
  }
  else {
    iVar1 = fact(param_1 + -1);
    iVar1 = iVar1 * param_1;
  }
  return iVar1;
}


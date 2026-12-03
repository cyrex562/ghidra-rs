
int fact(int param_1)

{
  int iVar1;
  
  iVar1 = 1;
  if (param_1 < 2) {
    return iVar1;
  }
  do {
    iVar1 = iVar1 * param_1;
    param_1 = param_1 + -1;
  } while (param_1 != 1);
  return iVar1;
}


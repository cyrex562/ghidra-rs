
int FUN_1002b3f2(int param_1,int param_2)

{
  int iVar1;
  
  iVar1 = param_1 - param_2;
  if (iVar1 != 0 && param_2 <= param_1) {
    iVar1 = 1;
  }
  if (param_1 < param_2) {
    iVar1 = -1;
  }
  return iVar1 + 1;
}


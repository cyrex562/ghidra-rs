
int FUN_1002b482(uint param_1,uint param_2)

{
  int iVar1;
  
  iVar1 = param_1 - param_2;
  if (param_1 >= param_2 && iVar1 != 0) {
    iVar1 = 1;
  }
  if (param_1 < param_2) {
    iVar1 = -1;
  }
  return iVar1 + 1;
}


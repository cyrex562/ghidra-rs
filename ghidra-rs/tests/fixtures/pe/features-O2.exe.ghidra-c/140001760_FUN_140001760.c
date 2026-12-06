
int FUN_140001760(int param_1,int param_2,int param_3)

{
  int iVar1;
  
  iVar1 = param_1;
  if (param_2 != 0) {
    do {
      param_1 = param_2;
      param_2 = iVar1 % param_1;
      param_3 = param_3 + 1;
      iVar1 = param_1;
    } while (param_2 != 0);
  }
  DAT_140038060 = param_3;
  return param_1;
}



int FUN_140001980(int param_1)

{
  int iVar1;
  int local_10;
  
  if (param_1 < 2) {
    local_10 = param_1;
  }
  else {
    local_10 = FUN_140001980(param_1 + -1);
    iVar1 = FUN_140001980(param_1 + -2);
    local_10 = local_10 + iVar1;
  }
  return local_10;
}


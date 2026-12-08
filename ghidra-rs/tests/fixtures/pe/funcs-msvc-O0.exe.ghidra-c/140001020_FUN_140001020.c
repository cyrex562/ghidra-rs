
int FUN_140001020(int param_1)

{
  int local_18;
  
  if (param_1 < 2) {
    local_18 = 1;
  }
  else {
    local_18 = FUN_140001020(param_1 + -1);
    local_18 = param_1 * local_18;
  }
  return local_18;
}


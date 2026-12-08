
int FUN_140001dd0(int param_1,int param_2,int param_3)

{
  int local_18;
  
  DAT_1400072a0 = param_3;
  if (param_2 == 0) {
    local_18 = param_1;
  }
  else {
    local_18 = FUN_140001dd0(param_2,param_1 % param_2,param_3 + 1);
  }
  return local_18;
}


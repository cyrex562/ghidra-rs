
int FUN_140002fe0(int param_1,int param_2)

{
  int iVar1;
  int local_res10 [6];
  int local_18;
  int local_14;
  
  local_14 = 0;
  local_res10[0] = param_2;
  for (local_18 = 0; local_18 < param_1; local_18 = local_18 + 1) {
    iVar1 = FUN_140001a10(local_res10,local_18);
    local_14 = local_14 + iVar1;
  }
  return local_14;
}


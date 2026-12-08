
int __thiscall FUN_00401a00(void *this,int param_1,int param_2,int param_3)

{
  int local_8;
  
  DAT_004051b8 = param_3;
  if (param_2 == 0) {
    local_8 = param_1;
  }
  else {
    local_8 = FUN_00401a00(this,param_2,param_1 % param_2,param_3 + 1);
  }
  return local_8;
}


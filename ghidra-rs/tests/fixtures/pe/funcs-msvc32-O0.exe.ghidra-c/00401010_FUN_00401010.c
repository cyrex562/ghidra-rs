
int __thiscall FUN_00401010(void *this,int param_1)

{
  int local_8;
  
  if (param_1 < 2) {
    local_8 = 1;
  }
  else {
    local_8 = FUN_00401010(this,param_1 + -1);
    local_8 = local_8 * param_1;
  }
  return local_8;
}


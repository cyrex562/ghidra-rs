
void div64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  if (param_3 == 0 && param_4 == 0) {
    return;
  }
  __aeabi_ldivmod(param_1,param_2);
  return;
}


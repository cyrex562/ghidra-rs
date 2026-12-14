
ulong mod64(ulong param_1,ulong param_2)

{
  ulong local_28;
  
  gp = &__global_pointer_;
  if (param_2 == 0) {
    local_28 = param_1;
  }
  else {
    if (param_2 != 0) {
      param_1 = param_1 % param_2;
    }
    local_28 = param_1;
  }
  return local_28;
}


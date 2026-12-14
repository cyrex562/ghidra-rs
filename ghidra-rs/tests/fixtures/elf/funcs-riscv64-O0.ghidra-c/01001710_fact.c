
long fact(int param_1)

{
  int iVar1;
  
  gp = &__global_pointer_;
  if (param_1 < 2) {
    param_1 = 1;
  }
  else {
    iVar1 = fact((long)(param_1 + -1));
    param_1 = param_1 * iVar1;
  }
  return (long)param_1;
}


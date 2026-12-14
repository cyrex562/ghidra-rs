
long fib(int param_1)

{
  int iVar1;
  
  gp = &__global_pointer_;
  if (1 < param_1) {
    iVar1 = fib((long)(param_1 + -1));
    param_1 = fib((long)(param_1 + -2));
    param_1 = iVar1 + param_1;
  }
  return (long)param_1;
}


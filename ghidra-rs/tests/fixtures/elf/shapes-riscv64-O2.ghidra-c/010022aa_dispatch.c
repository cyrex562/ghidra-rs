
long dispatch(undefined8 param_1,int param_2,int param_3)

{
  gp = &__global_pointer_;
  switch(param_1) {
  case 0:
    return (long)(param_2 + param_3);
  case 1:
    return (long)(param_2 - param_3);
  case 2:
    return (long)(param_3 * param_2);
  default:
    return 0;
  }
}


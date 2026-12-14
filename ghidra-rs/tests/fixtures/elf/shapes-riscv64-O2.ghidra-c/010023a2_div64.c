
long div64(long param_1,long param_2)

{
  gp = &__global_pointer_;
  if (param_2 == 0) {
    param_1 = 0;
  }
  else if (param_2 == 0) {
    param_1 = -1;
  }
  else {
    param_1 = param_1 / param_2;
  }
  return param_1;
}


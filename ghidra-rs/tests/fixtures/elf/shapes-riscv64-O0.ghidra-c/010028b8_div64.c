
long div64(long param_1,long param_2)

{
  long local_28;
  
  gp = &__global_pointer_;
  if (param_2 == 0) {
    local_28 = 0;
  }
  else if (param_2 == 0) {
    local_28 = -1;
  }
  else {
    local_28 = param_1 / param_2;
  }
  return local_28;
}


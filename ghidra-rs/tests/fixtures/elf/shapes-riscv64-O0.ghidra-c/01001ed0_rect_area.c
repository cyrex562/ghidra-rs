
long rect_area(int *param_1)

{
  gp = &__global_pointer_;
  return (long)((param_1[2] - *param_1) * (param_1[3] - param_1[1]));
}


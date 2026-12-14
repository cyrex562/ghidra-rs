
void rect_grow(int *param_1,int param_2)

{
  gp = &__global_pointer_;
  *param_1 = *param_1 - param_2;
  param_1[1] = param_1[1] - param_2;
  param_1[2] = param_1[2] + param_2;
  param_1[3] = param_2 + param_1[3];
  return;
}


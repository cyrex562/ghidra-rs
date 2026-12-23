
void mixed_make(float param_1,int *param_2,int param_3)

{
  *param_2 = param_3 << 1;
  param_2[1] = (int)(param_1 * 0.5);
  return;
}


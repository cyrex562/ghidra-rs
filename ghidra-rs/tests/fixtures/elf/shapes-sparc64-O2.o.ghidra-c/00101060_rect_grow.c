
/* WARNING: Removing unreachable block (ram,0x00101060) */
/* WARNING: Removing unreachable block (ram,0x00101094) */

int * rect_grow(int *param_1,int param_2)

{
  *param_1 = *param_1 - param_2;
  param_1[1] = param_1[1] - param_2;
  param_1[2] = param_1[2] + param_2;
  param_1[3] = param_1[3] + param_2;
  return param_1;
}


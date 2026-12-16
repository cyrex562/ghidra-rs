
int point_dist2(int *param_1,int *param_2)

{
  return (*param_1 - *param_2) * (*param_1 - *param_2) +
         (param_1[1] - param_2[1]) * (param_1[1] - param_2[1]);
}


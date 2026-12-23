
void vec3d_cross(double *param_1,double param_2,double param_3,double param_4,double param_5,
                double param_6,double param_7)

{
  *param_1 = param_7 * param_3 - param_4 * param_6;
  param_1[1] = param_5 * param_4 - param_2 * param_7;
  param_1[2] = param_2 * param_6 - param_3 * param_5;
  return;
}


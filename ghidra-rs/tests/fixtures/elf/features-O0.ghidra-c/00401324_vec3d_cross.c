
double * vec3d_cross(double *param_1)

{
  double in_stack_00000008;
  double in_stack_00000010;
  double in_stack_00000018;
  double in_stack_00000020;
  double in_stack_00000028;
  double in_stack_00000030;
  
  *param_1 = in_stack_00000030 * in_stack_00000010 - in_stack_00000028 * in_stack_00000018;
  param_1[1] = in_stack_00000020 * in_stack_00000018 - in_stack_00000030 * in_stack_00000008;
  param_1[2] = in_stack_00000028 * in_stack_00000008 - in_stack_00000020 * in_stack_00000010;
  return param_1;
}


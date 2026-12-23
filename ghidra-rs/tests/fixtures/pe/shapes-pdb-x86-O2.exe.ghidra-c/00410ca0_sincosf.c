
<NoType> __cdecl sincosf(float param_1,float *param_2,float *param_3)

{
  <NoType> <Var1;
  struct___f32__f32__ *in_stack_ffffffec;
  float in_stack_fffffff0;
  
  <Var1 = sincos_f32(in_stack_ffffffec,in_stack_fffffff0);
  *param_2 = (float)in_stack_ffffffec;
  *param_3 = in_stack_fffffff0;
  return <Var1;
}


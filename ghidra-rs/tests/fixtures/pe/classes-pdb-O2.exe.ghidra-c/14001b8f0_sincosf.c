
<NoType> __cdecl sincosf(float param_1,float *param_2,float *param_3)

{
  <NoType> <Var1;
  struct___f32__f32__ local_20;
  
  <Var1 = sincos_f32(&local_20,param_1);
  *param_2 = local_20._;
  *param_3 = local_20._;
  return <Var1;
}


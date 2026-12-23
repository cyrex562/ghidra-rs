
<NoType> __cdecl sincosx(float10 *param_1,float10 *param_2,float10 *param_3)

{
  <NoType> <Var1;
  struct___f80__f80__ local_48;
  float10 local_28;
  
  local_28 = *param_1;
  <Var1 = sincos_f80(&local_48,&local_28);
  *param_2 = local_48._;
  *param_3 = local_48._;
  return <Var1;
}


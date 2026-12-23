
undefined1 __cdecl __fmax(float10 *param_1,float10 *param_2,float10 *param_3,float10 *param_4)

{
  float16 local_d8;
  float16 local_c8;
  float16 local_b8;
  float10 local_a8;
  float16 local_98;
  float10 local_80;
  float10 local_74;
  float16 local_68;
  float16 local_58;
  float16 local_48 [3];
  
  local_68._0_10_ = *param_2;
  local_74 = *param_3;
  local_80 = *param_4;
  __extendxftf2(&local_68,param_2);
  local_58._0_10_ = local_74;
  __extendxftf2(&local_58,param_2);
  local_48[0]._0_10_ = local_80;
  __extendxftf2(local_48,param_2);
  fma_f128(&local_d8,&local_c8,&local_b8,(float16 *)param_4);
  __trunctfxf2(&local_a8,&local_98);
  *param_1 = local_a8;
  return (char)param_1;
}


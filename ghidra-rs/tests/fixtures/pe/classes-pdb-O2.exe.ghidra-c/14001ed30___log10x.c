
undefined1 __cdecl __log10x(float10 *param_1,float10 *param_2)

{
  float16 local_58;
  float10 local_48;
  float16 local_38;
  float16 local_28;
  
  local_28._0_10_ = *param_2;
  __extendxftf2(&local_28,param_2);
  log10_f128(&local_58,(float16 *)param_2);
  __trunctfxf2(&local_48,&local_38);
  *param_1 = local_48;
  return (char)param_1;
}


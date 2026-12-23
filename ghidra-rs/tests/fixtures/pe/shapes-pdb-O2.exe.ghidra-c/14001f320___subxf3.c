
undefined1 __cdecl __subxf3(float10 *param_1,float10 *param_2,float10 *param_3)

{
  float10 local_48;
  float10 local_38;
  float10 local_28;
  
  local_38 = *param_2;
  local_28 = -*param_3;
  add_f80(&local_48,&local_38,&local_28);
  *param_1 = local_48;
  return (char)param_1;
}


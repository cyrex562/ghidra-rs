
undefined1 __cdecl __sqrtx(float10 *param_1,float10 *param_2)

{
  float10 local_38;
  float10 local_28;
  
  local_28 = *param_2;
  sqrt_f80(&local_38,&local_28);
  *param_1 = local_38;
  return (char)param_1;
}


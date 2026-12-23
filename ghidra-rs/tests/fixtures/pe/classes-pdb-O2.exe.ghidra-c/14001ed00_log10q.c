
float16 * __cdecl log10q(float16 *__return_storage_ptr__,float16 *param_1)

{
  float16 *pfVar1;
  undefined8 local_18;
  undefined8 uStack_10;
  
  local_18 = *(undefined8 *)__return_storage_ptr__;
  uStack_10 = *(undefined8 *)((longlong)__return_storage_ptr__ + 8);
  pfVar1 = log10_f128((float16 *)&local_18,param_1);
  return pfVar1;
}



float16 * __cdecl
fmaq(float16 *__return_storage_ptr__,float16 *param_1,float16 *param_2,float16 *param_3)

{
  float16 *pfVar1;
  undefined8 local_38;
  undefined8 uStack_30;
  undefined8 local_28;
  undefined8 uStack_20;
  undefined8 local_18;
  undefined8 uStack_10;
  
  local_38 = *(undefined8 *)__return_storage_ptr__;
  uStack_30 = *(undefined8 *)((longlong)__return_storage_ptr__ + 8);
  local_28 = *(undefined8 *)param_1;
  uStack_20 = *(undefined8 *)((longlong)param_1 + 8);
  local_18 = *(undefined8 *)param_2;
  uStack_10 = *(undefined8 *)((longlong)param_2 + 8);
  pfVar1 = fma_f128((float16 *)&local_38,(float16 *)&local_28,(float16 *)&local_18,param_3);
  return pfVar1;
}


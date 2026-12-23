
float16 * __cdecl __subtf3(float16 *__return_storage_ptr__,float16 *param_1,float16 *param_2)

{
  float16 *pfVar1;
  undefined8 local_28;
  undefined8 uStack_20;
  undefined4 local_18;
  undefined4 uStack_14;
  undefined4 uStack_10;
  uint uStack_c;
  
  local_28 = *(undefined8 *)__return_storage_ptr__;
  uStack_20 = *(undefined8 *)((longlong)__return_storage_ptr__ + 8);
  local_18 = *(undefined4 *)param_1;
  uStack_14 = *(undefined4 *)((longlong)param_1 + 4);
  uStack_10 = *(undefined4 *)((longlong)param_1 + 8);
  uStack_c = *(uint *)((longlong)param_1 + 0xc) ^ 0x80000000;
  pfVar1 = add_f128((float16 *)&local_28,(float16 *)&local_18,param_2);
  return pfVar1;
}


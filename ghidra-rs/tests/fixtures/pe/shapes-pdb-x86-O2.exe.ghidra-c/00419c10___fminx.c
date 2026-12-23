
float10 * __cdecl __fminx(float10 *__return_storage_ptr__,float10 param_1,float10 param_2)

{
  float10 *in_EAX;
  float10 *pfVar1;
  undefined4 in_stack_00000008;
  uint in_stack_00000016;
  
  if ((NAN((float10)CONCAT28(param_1._0_2_,CONCAT44(in_stack_00000008,__return_storage_ptr__)))) ||
     (NAN((float10)CONCAT46(in_stack_00000016,param_1._4_6_)))) {
    return in_EAX;
  }
  pfVar1 = (float10 *)(int)param_1._0_2_;
  if (((in_stack_00000016 >> 0x10 ^ (uint)pfVar1) & 0x8000) == 0) {
    return pfVar1;
  }
  return (float10 *)CONCAT31((int3)(char)((unkuint10)param_1 >> 8),((uint)pfVar1 & 0x80000000) != 0)
  ;
}


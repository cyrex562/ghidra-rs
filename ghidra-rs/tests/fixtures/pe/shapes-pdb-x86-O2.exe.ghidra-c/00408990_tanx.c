
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

float10 * __cdecl tanx(float10 *__return_storage_ptr__,float10 param_1,float10 param_2,int param_3)

{
  float10 fVar1;
  undefined4 in_EAX;
  int in_ECX;
  undefined4 in_stack_00000008;
  
  fVar1 = (float10)CONCAT28(param_1._0_2_,CONCAT44(in_stack_00000008,__return_storage_ptr__));
  if (_DAT_00437740 <= ABS(fVar1)) {
    return (float10 *)CONCAT31((int3)((uint)in_EAX >> 8),fVar1 < -fVar1);
  }
  if (in_ECX == 0) {
    return (float10 *)0x0;
  }
  return (float10 *)0x0;
}



/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

float10 * __cdecl sin_f80(float10 *__return_storage_ptr__,float10 param_1)

{
  float10 fVar1;
  float10 *pfVar2;
  uint uVar3;
  undefined4 in_stack_00000008;
  float10 (*in_stack_ffffffa0) [2];
  
  fVar1 = (float10)CONCAT28(param_1._0_2_,CONCAT44(in_stack_00000008,__return_storage_ptr__));
  pfVar2 = (float10 *)(param_1._0_2_ & 0x7fff);
  if (pfVar2 == (float10 *)0x7fff) {
    return (float10 *)0x7fff;
  }
  if (ABS(fVar1) < _DAT_00437ce0) {
    if (pfVar2 < (float10 *)0x3fdf) {
      return pfVar2;
    }
    return pfVar2;
  }
  uVar3 = rem_pio2l__func_34(fVar1,in_stack_ffffffa0);
  pfVar2 = (float10 *)(uVar3 & 3);
  switch(pfVar2) {
  case (float10 *)0x0:
    return pfVar2;
  case (float10 *)0x1:
    return pfVar2;
  case (float10 *)0x2:
    return pfVar2;
  case (float10 *)0x3:
    return pfVar2;
  }
}



/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

float10 * __cdecl tan_f80(float10 *__return_storage_ptr__,float10 param_1)

{
  float10 fVar1;
  float10 *pfVar2;
  undefined4 in_stack_00000008;
  undefined2 in_stack_ffffff9a;
  undefined2 in_stack_ffffffa0;
  undefined2 in_stack_ffffffa2;
  undefined4 in_stack_ffffffa8;
  undefined4 in_stack_ffffffac;
  undefined2 uVar3;
  undefined2 in_stack_ffffffba;
  unkbyte10 local_30;
  unkbyte10 local_24;
  
  fVar1 = (float10)CONCAT28(param_1._0_2_,CONCAT44(in_stack_00000008,__return_storage_ptr__));
  uVar3 = SUB42(__return_storage_ptr__,0);
  pfVar2 = (float10 *)(param_1._0_2_ & 0x7fff);
  if (pfVar2 == (float10 *)0x7fff) {
    return (float10 *)0x7fff;
  }
  if (_DAT_00437498 <= ABS(fVar1)) {
    rem_pio2l__func_34((float10)CONCAT28(param_1._0_2_,
                                         CONCAT44(in_stack_00000008,__return_storage_ptr__)),
                       (float10 (*) [2])CONCAT22(in_stack_ffffffa2,in_stack_ffffffa0));
    pfVar2 = tanx((float10 *)local_30,
                  (float10)CONCAT28((short)((unkuint10)local_24 >> 0x20),
                                    CONCAT44((int)local_24,
                                             CONCAT22(in_stack_ffffff9a,
                                                      (short)((unkuint10)local_30 >> 0x40)))),
                  (float10)CONCAT28(uVar3,CONCAT44(in_stack_ffffffac,in_stack_ffffffa8)),
                  CONCAT22(in_stack_ffffffba,param_1._0_2_));
    return pfVar2;
  }
  if (pfVar2 < (float10 *)0x3fdf) {
    return pfVar2;
  }
  if (_DAT_004374a4 <= ABS(fVar1)) {
    return (float10 *)CONCAT31((int3)((uint)pfVar2 >> 8),fVar1 < -fVar1);
  }
  return (float10 *)0x0;
}


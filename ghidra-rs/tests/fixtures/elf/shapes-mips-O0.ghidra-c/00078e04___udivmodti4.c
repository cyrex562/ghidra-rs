
u128 * __udivmodti4(u128 *__return_storage_ptr__,u128 a,__u128 maybe_rem)

{
  undefined1 a_ [16];
  undefined1 b_ [16];
  u128 *puVar1;
  undefined8 in_stack_00000008;
  undefined4 in_stack_0000001c;
  __u128 in_stack_00000020;
  
  a_._4_4_ = a._4_4_;
  a_._0_4_ = (undefined4)a;
  a_._8_8_ = in_stack_00000008;
  b_._8_4_ = maybe_rem;
  b_._0_8_ = SUB168((undefined1  [16])a >> 0x40,0);
  b_._12_4_ = in_stack_0000001c;
  puVar1 = udivmod__func_180(__return_storage_ptr__,(u128)a_,(u128)b_,in_stack_00000020);
  return puVar1;
}


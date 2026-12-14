
u128 * __umodti3(u128 *__return_storage_ptr__,u128 a)

{
  undefined1 a_ [16];
  undefined4 unaff_s8;
  undefined4 unaff_retaddr;
  u128 in_stack_00000000;
  u128 *local_18;
  
  a_._12_4_ = unaff_retaddr;
  a_._8_4_ = unaff_s8;
  a_._4_4_ = a._4_4_;
  a_._0_4_ = (undefined4)a;
                    /* Unresolved local var: u128 r@[???] */
  udivmod__func_180(__return_storage_ptr__,(u128)a_,in_stack_00000000,
                    SUB164((undefined1  [16])a >> 0x40,0));
  return local_18;
}


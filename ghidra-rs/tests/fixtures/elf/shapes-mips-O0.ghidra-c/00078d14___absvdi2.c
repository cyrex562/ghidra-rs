
i64 __absvdi2(i64 a)

{
  undefined1 a_ [16];
  undefined1 b_ [16];
  int iVar1;
  undefined4 in_v1;
  u128 *__return_storage_ptr__;
  undefined4 in_a2;
  undefined4 in_a3;
  undefined4 unaff_s8;
  undefined4 unaff_retaddr;
  __u128 in_stack_00000000;
  i64 iStack_28;
  undefined1 auStack_20 [8];
  
  iVar1 = (int)((ulonglong)a >> 0x20);
  __return_storage_ptr__ = (u128 *)a;
                    /* Unresolved local var: i64 x@[???]
                       Unresolved local var: u64 N@[???] */
  if (a < 0) {
    iVar1 = -(iVar1 + (uint)(__return_storage_ptr__ != (u128 *)0x0));
  }
  if (iVar1 < 0) {
    trap(0);
    iVar1 = ((uint)__return_storage_ptr__ ^ (int)__return_storage_ptr__ >> 0x1f) -
            ((int)__return_storage_ptr__ >> 0x1f);
    if (iVar1 < 0) {
      trap(0);
      a_._12_4_ = unaff_retaddr;
      a_._8_4_ = auStack_20 + 0x10;
      a_._4_4_ = in_a3;
      a_._0_4_ = in_a2;
      b_._4_4_ = unaff_retaddr;
      b_._0_4_ = auStack_20 + 0x18;
      b_._8_4_ = unaff_s8;
      b_._12_4_ = unaff_retaddr;
      udivmod__func_180(__return_storage_ptr__,(u128)a_,(u128)b_,in_stack_00000000);
      return iStack_28;
    }
    return CONCAT44(in_v1,iVar1);
  }
  if (a < 0) {
    __return_storage_ptr__ = (u128 *)-(int)__return_storage_ptr__;
  }
  return CONCAT44(iVar1,__return_storage_ptr__);
}


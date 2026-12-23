
i32 __absvsi2(i32 a)

{
  u128 *a_;
  undefined8 in_r0;
  undefined4 in_register_00000018;
  longlong lVar1;
  u128 *__return_storage_ptr__;
  u128 *in__r5;
  __u128 in__r6;
  i32 iStack_28;
  
                    /* Unresolved local var: i32 x@[???]
                       Unresolved local var: i32 sign@[???]
                       Unresolved local var: u32 N@[???] */
  a_ = (u128 *)(a >> 0x1f);
  lVar1 = (CONCAT44(in_register_00000018,a) ^ (longlong)(int)a_) - (longlong)(int)a_;
  __return_storage_ptr__ = (u128 *)lVar1;
  if (lVar1 < 0) {
    trapWord(0x1f,in_r0,in_r0);
    udivmod__func_180(__return_storage_ptr__,a_,in__r5,in__r6);
    return iStack_28;
  }
  return (i32)__return_storage_ptr__;
}



i64 __absvdi2(i64 a)

{
  u128 *b_;
  u128 *a_;
  undefined8 in_r0;
  ulonglong in_r3;
  ulonglong uVar1;
  longlong lVar2;
  u128 *__return_storage_ptr__;
  ulonglong in_r4;
  ulonglong uVar3;
  __u128 in__r6;
  i64 iStack_38;
  
                    /* Unresolved local var: i64 x@[???]
                       Unresolved local var: u64 N@[???] */
  b_ = (u128 *)((int)in_r3 >> 0x1f);
  uVar3 = (ulonglong)(int)b_;
  uVar1 = (in_r3 ^ uVar3) - (uVar3 + ((in_r4 ^ uVar3) < uVar3));
  if (-1 < (longlong)uVar1) {
    return CONCAT44((int)uVar1,(int)((in_r4 ^ uVar3) - uVar3));
  }
  trapWord(0x1f,in_r0,in_r0);
  a_ = (u128 *)((int)uVar1 >> 0x1f);
  lVar2 = (uVar1 ^ (longlong)(int)a_) - (longlong)(int)a_;
  __return_storage_ptr__ = (u128 *)lVar2;
  if (lVar2 < 0) {
    trapWord(0x1f,in_r0,in_r0);
    udivmod__func_180(__return_storage_ptr__,a_,b_,in__r6);
    return iStack_38;
  }
  return CONCAT44(__return_storage_ptr__,a_);
}


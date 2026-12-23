
i64 __negvdi2(i64 a)

{
  int iVar1;
  u128 *b_;
  u128 *a_;
  undefined8 in_r0;
  ulonglong in_r3;
  longlong lVar2;
  u128 *__return_storage_ptr__;
  ulonglong in_r4;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong in_r6;
  ulonglong uVar5;
  ulonglong uVar6;
  i64 iStack_58;
  
                    /* Unresolved local var: u64 N@[???]
                       Unresolved local var: i64 min@[???] */
  if (in_r4 != 0 || in_r3 != 0x80000000) {
    return CONCAT44((int)-((in_r4 != 0) + in_r3),(int)-in_r4);
  }
  trapWord(0x1f,in_r0,in_r0);
  iVar1 = (int)in_r3 >> 0x1f;
  uVar6 = (ulonglong)iVar1;
  uVar5 = in_r6 ^ uVar6;
  uVar3 = in_r4 ^ uVar6;
  uVar4 = uVar3 - (uVar6 + (uVar5 < uVar6));
  uVar3 = (in_r3 ^ uVar6) - (uVar6 + (uVar3 < uVar6 || uVar3 - uVar6 < (ulonglong)(uVar5 < uVar6)));
  if (-1 < (longlong)uVar3) {
    return CONCAT44((int)uVar3,(int)uVar4);
  }
  trapWord(0x1f,in_r0,in_r0);
  b_ = (u128 *)((int)uVar3 >> 0x1f);
  uVar6 = (ulonglong)(int)b_;
  uVar4 = uVar4 ^ uVar6;
  uVar3 = (uVar3 ^ uVar6) - (uVar6 + (uVar4 < uVar6));
  if (-1 < (longlong)uVar3) {
    return CONCAT44((int)uVar3,(int)(uVar4 - uVar6));
  }
  trapWord(0x1f,in_r0,in_r0);
  a_ = (u128 *)((int)uVar3 >> 0x1f);
  lVar2 = (uVar3 ^ (longlong)(int)a_) - (longlong)(int)a_;
  __return_storage_ptr__ = (u128 *)lVar2;
  if (lVar2 < 0) {
    trapWord(0x1f,in_r0,in_r0);
    udivmod__func_180(__return_storage_ptr__,a_,b_,(__u128)((int)uVar5 - iVar1));
    return iStack_58;
  }
  return CONCAT44(__return_storage_ptr__,a_);
}


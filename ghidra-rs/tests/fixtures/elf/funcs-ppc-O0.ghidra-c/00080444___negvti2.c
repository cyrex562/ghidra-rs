
i128 * __negvti2(i128 *__return_storage_ptr__,i128 *a)

{
  u128 *b_;
  u128 *a_;
  undefined8 in_r0;
  undefined4 in_register_00000018;
  ulonglong uVar1;
  longlong lVar2;
  u128 *__return_storage_ptr___00;
  undefined4 in_register_00000020;
  ulonglong uVar3;
  longlong in_r5;
  ulonglong uVar4;
  ulonglong in_r6;
  ulonglong uVar5;
  ulonglong uVar6;
  i128 *piStack_68;
  
  uVar3 = CONCAT44(in_register_00000020,a);
  uVar1 = CONCAT44(in_register_00000018,__return_storage_ptr__);
                    /* Unresolved local var: u128 N@[???]
                       Unresolved local var: i128 min@[???] */
  if ((in_r6 != 0 || uVar3 != 0) || (in_r5 != 0 || uVar1 != 0x80000000)) {
    return (i128 *)-((uint)(uVar3 != 0 ||
                           -uVar3 < (ulonglong)
                                    (in_r5 != 0 || (ulonglong)-in_r5 < (ulonglong)(in_r6 != 0))) +
                    (int)__return_storage_ptr__);
  }
  trapWord(0x1f,in_r0,in_r0);
  if (uVar3 != 0 || uVar1 != 0x80000000) {
    return (i128 *)-((uint)(uVar3 != 0) + (int)__return_storage_ptr__);
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar6 = (ulonglong)((int)__return_storage_ptr__ >> 0x1f);
  uVar5 = in_r6 ^ uVar6;
  uVar3 = uVar3 ^ uVar6;
  uVar1 = (uVar1 ^ uVar6) - (uVar6 + (uVar3 < uVar6 || uVar3 - uVar6 < (ulonglong)(uVar5 < uVar6)));
  if (-1 < (longlong)uVar1) {
    return (i128 *)uVar1;
  }
  trapWord(0x1f,in_r0,in_r0);
  b_ = (u128 *)((int)(i128 *)uVar1 >> 0x1f);
  uVar4 = (ulonglong)(int)b_;
  uVar1 = (uVar1 ^ uVar4) - (uVar4 + ((uVar3 - (uVar6 + (uVar5 < uVar6)) ^ uVar4) < uVar4));
  if (-1 < (longlong)uVar1) {
    return (i128 *)uVar1;
  }
  trapWord(0x1f,in_r0,in_r0);
  a_ = (u128 *)((int)(i128 *)uVar1 >> 0x1f);
  lVar2 = (uVar1 ^ (longlong)(int)a_) - (longlong)(int)a_;
  __return_storage_ptr___00 = (u128 *)lVar2;
  if (lVar2 < 0) {
    trapWord(0x1f,in_r0,in_r0);
    udivmod__func_180(__return_storage_ptr___00,a_,b_,
                      (__u128)((int)uVar5 - ((int)__return_storage_ptr__ >> 0x1f)));
    return piStack_68;
  }
  return (i128 *)__return_storage_ptr___00;
}


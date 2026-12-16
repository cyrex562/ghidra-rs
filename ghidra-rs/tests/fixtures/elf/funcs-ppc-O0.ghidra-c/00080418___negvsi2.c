
i32 __negvsi2(i32 a)

{
  u128 *b_;
  u128 *a_;
  undefined8 in_r0;
  undefined4 in_register_00000018;
  ulonglong uVar1;
  longlong lVar2;
  u128 *__return_storage_ptr__;
  ulonglong uVar3;
  longlong in_r5;
  ulonglong uVar4;
  ulonglong in_r6;
  ulonglong uVar5;
  i32 iStack_78;
  
  uVar1 = CONCAT44(in_register_00000018,a);
                    /* Unresolved local var: u32 N@[???]
                       Unresolved local var: i32 min@[???] */
  uVar3 = uVar1 ^ 0x80000000;
  if ((uVar3 & 0xffffffff) != 0) {
    return -a;
  }
  trapWord(0x1f,in_r0,in_r0);
  if ((in_r6 != 0 || uVar3 != 0) || (in_r5 != 0 || uVar1 != 0x80000000)) {
    return -((uint)(uVar3 != 0 ||
                   -uVar3 < (ulonglong)(in_r5 != 0 || (ulonglong)-in_r5 < (ulonglong)(in_r6 != 0)))
            + a);
  }
  trapWord(0x1f,in_r0,in_r0);
  if (uVar3 != 0) {
    return -((uint)(uVar3 != 0) + a);
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar5 = (ulonglong)(a >> 0x1f);
  uVar3 = in_r6 ^ uVar5;
  uVar1 = (uVar1 ^ uVar5) - (uVar5 + (uVar3 < uVar5));
  if (-1 < (longlong)uVar1) {
    return (int)uVar1;
  }
  trapWord(0x1f,in_r0,in_r0);
  b_ = (u128 *)((int)uVar1 >> 0x1f);
  uVar4 = (ulonglong)(int)b_;
  uVar1 = (uVar1 ^ uVar4) - (uVar4 + ((-(ulonglong)(uVar3 < uVar5) ^ uVar4) < uVar4));
  if (-1 < (longlong)uVar1) {
    return (int)uVar1;
  }
  trapWord(0x1f,in_r0,in_r0);
  a_ = (u128 *)((int)uVar1 >> 0x1f);
  lVar2 = (uVar1 ^ (longlong)(int)a_) - (longlong)(int)a_;
  __return_storage_ptr__ = (u128 *)lVar2;
  if (lVar2 < 0) {
    trapWord(0x1f,in_r0,in_r0);
    udivmod__func_180(__return_storage_ptr__,a_,b_,(__u128)((int)uVar3 - (a >> 0x1f)));
    return iStack_78;
  }
  return (i32)__return_storage_ptr__;
}


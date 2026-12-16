
i32 __addvsi3(i32 a,i32 b)

{
  u128 *b_;
  u128 *a_;
  undefined8 in_r0;
  undefined4 in_register_00000018;
  ulonglong uVar1;
  int iVar3;
  longlong lVar2;
  u128 *__return_storage_ptr__;
  undefined4 in_register_00000020;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong in_r6;
  i32 iStack_88;
  
                    /* Unresolved local var: i32 sum@[???] */
  uVar1 = CONCAT44(in_register_00000020,b) + CONCAT44(in_register_00000018,a);
  uVar5 = uVar1 ^ CONCAT44(in_register_00000018,a);
  iVar3 = (int)uVar1;
  if (-1 < (longlong)(uVar5 & (uVar1 ^ CONCAT44(in_register_00000020,b)))) {
    return iVar3;
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar4 = uVar1 ^ 0x80000000;
  if ((uVar4 & 0xffffffff) != 0) {
    return -iVar3;
  }
  trapWord(0x1f,in_r0,in_r0);
  if ((in_r6 != 0 || uVar4 != 0) || (uVar5 != 0 || uVar1 != 0x80000000)) {
    return -((uint)(uVar4 != 0 ||
                   -uVar4 < (ulonglong)(uVar5 != 0 || -uVar5 < (ulonglong)(in_r6 != 0))) + iVar3);
  }
  trapWord(0x1f,in_r0,in_r0);
  if (uVar4 != 0) {
    return -((uint)(uVar4 != 0) + iVar3);
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar4 = (ulonglong)(iVar3 >> 0x1f);
  uVar5 = in_r6 ^ uVar4;
  uVar1 = (uVar1 ^ uVar4) - (uVar4 + (uVar5 < uVar4));
  if (-1 < (longlong)uVar1) {
    return (int)uVar1;
  }
  trapWord(0x1f,in_r0,in_r0);
  b_ = (u128 *)((int)uVar1 >> 0x1f);
  uVar6 = (ulonglong)(int)b_;
  uVar1 = (uVar1 ^ uVar6) - (uVar6 + ((-(ulonglong)(uVar5 < uVar4) ^ uVar6) < uVar6));
  if (-1 < (longlong)uVar1) {
    return (int)uVar1;
  }
  trapWord(0x1f,in_r0,in_r0);
  a_ = (u128 *)((int)uVar1 >> 0x1f);
  lVar2 = (uVar1 ^ (longlong)(int)a_) - (longlong)(int)a_;
  __return_storage_ptr__ = (u128 *)lVar2;
  if (lVar2 < 0) {
    trapWord(0x1f,in_r0,in_r0);
    udivmod__func_180(__return_storage_ptr__,a_,b_,(__u128)((int)uVar5 - (iVar3 >> 0x1f)));
    return iStack_88;
  }
  return (i32)__return_storage_ptr__;
}


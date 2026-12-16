
i32 __subvsi3(i32 a,i32 b)

{
  u128 *b_;
  u128 *a_;
  undefined8 in_r0;
  undefined4 in_register_00000018;
  ulonglong uVar1;
  ulonglong uVar2;
  int iVar4;
  longlong lVar3;
  u128 *__return_storage_ptr__;
  undefined4 in_register_00000020;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong in_r6;
  i32 iStack_a8;
  
                    /* Unresolved local var: i32 sum@[???] */
  uVar5 = CONCAT44(in_register_00000018,a);
  uVar1 = uVar5 - CONCAT44(in_register_00000020,b);
  uVar6 = uVar1 ^ uVar5;
  uVar5 = uVar6 & (CONCAT44(in_register_00000020,b) ^ uVar5);
  if (-1 < (longlong)uVar5) {
    return (i32)uVar1;
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar2 = uVar6 + uVar1 + (ulonglong)CARRY8(in_r6,uVar5);
  uVar1 = uVar2 ^ uVar1;
  if (-1 < (longlong)(uVar1 & (uVar2 ^ uVar6))) {
    return (i32)uVar2;
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar6 = in_r6 + uVar5 + uVar2;
  uVar2 = uVar6 ^ uVar2;
  iVar4 = (int)uVar6;
  if (-1 < (longlong)(uVar2 & (uVar6 ^ in_r6 + uVar5))) {
    return iVar4;
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar5 = uVar6 ^ 0x80000000;
  if ((uVar5 & 0xffffffff) != 0) {
    return -iVar4;
  }
  trapWord(0x1f,in_r0,in_r0);
  if ((uVar1 != 0 || uVar5 != 0) || (uVar2 != 0 || uVar6 != 0x80000000)) {
    return -((uint)(uVar5 != 0 ||
                   -uVar5 < (ulonglong)(uVar2 != 0 || -uVar2 < (ulonglong)(uVar1 != 0))) + iVar4);
  }
  trapWord(0x1f,in_r0,in_r0);
  if (uVar5 != 0) {
    return -((uint)(uVar5 != 0) + iVar4);
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar2 = (ulonglong)(iVar4 >> 0x1f);
  uVar1 = uVar1 ^ uVar2;
  uVar5 = (uVar6 ^ uVar2) - (uVar2 + (uVar1 < uVar2));
  if (-1 < (longlong)uVar5) {
    return (int)uVar5;
  }
  trapWord(0x1f,in_r0,in_r0);
  b_ = (u128 *)((int)uVar5 >> 0x1f);
  uVar6 = (ulonglong)(int)b_;
  uVar5 = (uVar5 ^ uVar6) - (uVar6 + ((-(ulonglong)(uVar1 < uVar2) ^ uVar6) < uVar6));
  if (-1 < (longlong)uVar5) {
    return (int)uVar5;
  }
  trapWord(0x1f,in_r0,in_r0);
  a_ = (u128 *)((int)uVar5 >> 0x1f);
  lVar3 = (uVar5 ^ (longlong)(int)a_) - (longlong)(int)a_;
  __return_storage_ptr__ = (u128 *)lVar3;
  if (lVar3 < 0) {
    trapWord(0x1f,in_r0,in_r0);
    udivmod__func_180(__return_storage_ptr__,a_,b_,(__u128)((int)uVar1 - (iVar4 >> 0x1f)));
    return iStack_a8;
  }
  return (i32)__return_storage_ptr__;
}


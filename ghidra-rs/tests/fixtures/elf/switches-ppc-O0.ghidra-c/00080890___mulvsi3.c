
i32 __mulvsi3(i32 a,i32 b)

{
  u128 *b_;
  u128 *a_;
  undefined8 in_r0;
  int in_register_00000018;
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  int iVar5;
  longlong lVar4;
  u128 *__return_storage_ptr__;
  undefined4 in_register_00000020;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  i32 iStack_c8;
  
                    /* Unresolved local var: c_int overflow@[???]
                       Unresolved local var: i32 sum@[???] */
  uVar6 = CONCAT44(in_register_00000020,b);
  uVar1 = (longlong)a * (longlong)b;
  uVar8 = (ulonglong)((longlong)a * (longlong)b) >> 0x20 ^ (longlong)((int)uVar1 >> 0x1f);
  uVar3 = (ulonglong)(uVar8 != 0);
  if (in_register_00000018 < 0) {
    uVar6 = uVar6 ^ 0x80000000;
    if ((uVar6 & 0xffffffff) == 0) goto LAB_000808dc;
  }
  if (uVar3 == 0) {
    return (int)uVar1;
  }
LAB_000808dc:
  trapWord(0x1f,in_r0,in_r0);
  uVar2 = uVar1 - (uVar3 + (uVar6 < uVar8));
  uVar9 = uVar2 ^ uVar1;
  if (-1 < (longlong)(uVar9 & (uVar3 ^ uVar1))) {
    return (i32)uVar2;
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar3 = uVar2 - (uVar6 - uVar8);
  uVar7 = uVar3 ^ uVar2;
  uVar1 = uVar7 & (uVar6 - uVar8 ^ uVar2);
  if (-1 < (longlong)uVar1) {
    return (i32)uVar3;
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar6 = uVar7 + uVar3 + (ulonglong)CARRY8(uVar9,uVar1);
  uVar3 = uVar6 ^ uVar3;
  if (-1 < (longlong)(uVar3 & (uVar6 ^ uVar7))) {
    return (i32)uVar6;
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar8 = uVar9 + uVar1 + uVar6;
  uVar6 = uVar8 ^ uVar6;
  iVar5 = (int)uVar8;
  if (-1 < (longlong)(uVar6 & (uVar8 ^ uVar9 + uVar1))) {
    return iVar5;
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar1 = uVar8 ^ 0x80000000;
  if ((uVar1 & 0xffffffff) != 0) {
    return -iVar5;
  }
  trapWord(0x1f,in_r0,in_r0);
  if ((uVar3 != 0 || uVar1 != 0) || (uVar6 != 0 || uVar8 != 0x80000000)) {
    return -((uint)(uVar1 != 0 ||
                   -uVar1 < (ulonglong)(uVar6 != 0 || -uVar6 < (ulonglong)(uVar3 != 0))) + iVar5);
  }
  trapWord(0x1f,in_r0,in_r0);
  if (uVar1 != 0) {
    return -((uint)(uVar1 != 0) + iVar5);
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar6 = (ulonglong)(iVar5 >> 0x1f);
  uVar3 = uVar3 ^ uVar6;
  uVar1 = (uVar8 ^ uVar6) - (uVar6 + (uVar3 < uVar6));
  if (-1 < (longlong)uVar1) {
    return (int)uVar1;
  }
  trapWord(0x1f,in_r0,in_r0);
  b_ = (u128 *)((int)uVar1 >> 0x1f);
  uVar8 = (ulonglong)(int)b_;
  uVar1 = (uVar1 ^ uVar8) - (uVar8 + ((-(ulonglong)(uVar3 < uVar6) ^ uVar8) < uVar8));
  if (-1 < (longlong)uVar1) {
    return (int)uVar1;
  }
  trapWord(0x1f,in_r0,in_r0);
  a_ = (u128 *)((int)uVar1 >> 0x1f);
  lVar4 = (uVar1 ^ (longlong)(int)a_) - (longlong)(int)a_;
  __return_storage_ptr__ = (u128 *)lVar4;
  if (lVar4 < 0) {
    trapWord(0x1f,in_r0,in_r0);
    udivmod__func_180(__return_storage_ptr__,a_,b_,(__u128)((int)uVar3 - (iVar5 >> 0x1f)));
    return iStack_c8;
  }
  return (i32)__return_storage_ptr__;
}


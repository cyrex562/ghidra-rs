
i64 __addvdi3(i64 a,i64 b)

{
  bool bVar1;
  int iVar2;
  u128 *b_;
  u128 *a_;
  undefined8 in_r0;
  ulonglong in_r3;
  ulonglong uVar3;
  ulonglong uVar4;
  longlong lVar5;
  u128 *__return_storage_ptr__;
  ulonglong in_r4;
  ulonglong uVar6;
  ulonglong in_r5;
  ulonglong in_r6;
  ulonglong uVar7;
  i64 iStack_98;
  
                    /* Unresolved local var: i64 sum@[???] */
  uVar6 = in_r6 + in_r4;
  uVar3 = in_r5 + in_r3 + (ulonglong)CARRY8(in_r6,in_r4);
  uVar7 = uVar3 ^ in_r3;
  if (-1 < (longlong)(uVar7 & (uVar3 ^ in_r5))) {
    return CONCAT44((int)uVar3,(int)uVar6);
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar4 = uVar6 + uVar3;
  uVar3 = uVar4 ^ uVar3;
  uVar6 = uVar3 & (uVar4 ^ uVar6);
  if (-1 < (longlong)uVar6) {
    return CONCAT44((int)uVar4,(int)uVar6);
  }
  trapWord(0x1f,in_r0,in_r0);
  uVar6 = uVar4 ^ 0x80000000;
  if ((uVar6 & 0xffffffff) != 0) {
    return CONCAT44((int)-uVar4,(int)uVar6);
  }
  trapWord(0x1f,in_r0,in_r0);
  if ((uVar7 != 0 || uVar6 != 0) || (uVar3 != 0 || uVar4 != 0x80000000)) {
    bVar1 = -uVar3 < (ulonglong)(uVar7 != 0);
    return CONCAT44((int)-((uVar6 != 0 || -uVar6 < (ulonglong)(uVar3 != 0 || bVar1)) + uVar4),
                    (int)-((uVar3 != 0 || bVar1) + uVar6));
  }
  trapWord(0x1f,in_r0,in_r0);
  if (uVar6 != 0) {
    return CONCAT44((int)-((uVar6 != 0) + uVar4),(int)-uVar6);
  }
  trapWord(0x1f,in_r0,in_r0);
  iVar2 = (int)uVar4 >> 0x1f;
  uVar6 = (ulonglong)iVar2;
  uVar7 = uVar7 ^ uVar6;
  uVar3 = -(ulonglong)(uVar7 < uVar6);
  uVar6 = (uVar4 ^ uVar6) - (uVar6 + (uVar7 < uVar6));
  if (-1 < (longlong)uVar6) {
    return CONCAT44((int)uVar6,(int)uVar3);
  }
  trapWord(0x1f,in_r0,in_r0);
  b_ = (u128 *)((int)uVar6 >> 0x1f);
  uVar4 = (ulonglong)(int)b_;
  uVar3 = uVar3 ^ uVar4;
  uVar6 = (uVar6 ^ uVar4) - (uVar4 + (uVar3 < uVar4));
  if (-1 < (longlong)uVar6) {
    return CONCAT44((int)uVar6,(int)(uVar3 - uVar4));
  }
  trapWord(0x1f,in_r0,in_r0);
  a_ = (u128 *)((int)uVar6 >> 0x1f);
  lVar5 = (uVar6 ^ (longlong)(int)a_) - (longlong)(int)a_;
  __return_storage_ptr__ = (u128 *)lVar5;
  if (lVar5 < 0) {
    trapWord(0x1f,in_r0,in_r0);
    udivmod__func_180(__return_storage_ptr__,a_,b_,(__u128)((int)uVar7 - iVar2));
    return iStack_98;
  }
  return CONCAT44(__return_storage_ptr__,a_);
}


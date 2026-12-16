
c_int memcmp(u8 *vl,u8 *vr,usize n)

{
  longlong lVar1;
  byte *pbVar2;
  undefined4 in_register_00000028;
  byte *pbVar3;
  longlong lVar4;
  
                    /* Unresolved local var: usize i@[???] */
  lVar4 = CONCAT44(in_register_00000028,n);
  if (n != 0) {
                    /* Unresolved local var: c_int compared@[???] */
    pbVar3 = vl + -1;
    pbVar2 = vr + -1;
    do {
      pbVar2 = pbVar2 + 1;
      pbVar3 = pbVar3 + 1;
      lVar1 = (ulonglong)*pbVar3 - (ulonglong)*pbVar2;
      if (lVar1 != 0) goto LAB_00042f74;
      lVar4 = lVar4 + -1;
    } while (lVar4 != 0);
  }
  lVar1 = 0;
LAB_00042f74:
  return (c_int)lVar1;
}


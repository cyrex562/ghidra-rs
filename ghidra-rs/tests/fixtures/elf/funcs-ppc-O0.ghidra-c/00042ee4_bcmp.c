
c_int bcmp(u8 *vl,u8 *vr,usize n)

{
  u8 *puVar1;
  undefined4 in_register_00000028;
  u8 *puVar2;
  longlong lVar3;
  
                    /* Unresolved local var: usize index@[???] */
  lVar3 = CONCAT44(in_register_00000028,n);
  if (n != 0) {
    puVar2 = vl + -1;
    puVar1 = vr + -1;
    do {
      puVar1 = puVar1 + 1;
      puVar2 = puVar2 + 1;
      if (*puVar2 != *puVar1) {
        return 1;
      }
      lVar3 = lVar3 + -1;
    } while (lVar3 != 0);
  }
  return 0;
}



c_int wcsncmp(i32 *a,i32 *b,usize max)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  
                    /* Unresolved local var: usize i@[???] */
  if (a == b) {
    return 0;
  }
  iVar1 = *a;
  iVar3 = *b;
  if (iVar1 == iVar3) {
    uVar2 = 0;
    do {
      if (iVar1 == 0) {
        return 0;
      }
      if (max <= uVar2) {
        return 0;
      }
      iVar1 = a[1];
      a = a + 1;
      iVar3 = b[1];
      b = b + 1;
      uVar2 = uVar2 + 1;
    } while (iVar1 == iVar3);
    if (max <= uVar2) {
      return 0;
    }
  }
  else if (max == 0) {
    return 0;
  }
  if (iVar1 < iVar3) {
    return -1;
  }
  return 1;
}


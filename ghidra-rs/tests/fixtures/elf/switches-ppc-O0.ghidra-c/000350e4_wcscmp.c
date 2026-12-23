
c_int wcscmp(i32 *a,i32 *b)

{
  c_int cVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  
                    /* Unresolved local var: usize i@[???] */
  if (a == b) {
    return 0;
  }
  iVar2 = *a;
  iVar4 = *b;
  if (iVar2 == iVar4) {
    iVar3 = 0;
    do {
      if (iVar2 == 0) {
        return 0;
      }
      if (iVar3 == -1) {
        return 0;
      }
      iVar2 = a[1];
      a = a + 1;
      iVar4 = b[1];
      b = b + 1;
      iVar3 = iVar3 + 1;
    } while (iVar2 == iVar4);
    if (iVar3 == -1) {
      return 0;
    }
  }
  cVar1 = -1;
  if (iVar4 <= iVar2) {
    cVar1 = 1;
  }
  return cVar1;
}


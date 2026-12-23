
c_int __strcoll_l(c_char *a,c_char *b)

{
  c_int cVar1;
  c_char cVar2;
  int iVar3;
  c_char cVar4;
  
                    /* Unresolved local var: usize i@[???] */
  if (a == b) {
    return 0;
  }
  cVar2 = *a;
  cVar4 = *b;
  if (cVar2 == cVar4) {
    iVar3 = 0;
    do {
      if (cVar2 == 0) {
        return 0;
      }
      if (iVar3 == -1) {
        return 0;
      }
      cVar2 = a[1];
      a = a + 1;
      cVar4 = b[1];
      b = b + 1;
      iVar3 = iVar3 + 1;
    } while (cVar2 == cVar4);
    if (iVar3 == -1) {
      return 0;
    }
  }
  cVar1 = -1;
  if (cVar4 <= cVar2) {
    cVar1 = 1;
  }
  return cVar1;
}



c_int strncmp(c_char *a,c_char *b,usize max)

{
  c_int cVar1;
  c_char cVar2;
  uint uVar3;
  c_char cVar4;
  
                    /* Unresolved local var: usize i@[???] */
  if (a == b) {
    return 0;
  }
  cVar2 = *a;
  cVar4 = *b;
  cVar1 = 0;
  uVar3 = 0;
  if (cVar2 == cVar4) {
    do {
      if (cVar2 == 0) {
        return 0;
      }
      if (max <= uVar3) {
        return 0;
      }
      cVar2 = a[1];
      a = a + 1;
      cVar4 = b[1];
      b = b + 1;
      uVar3 = uVar3 + 1;
    } while (cVar2 == cVar4);
  }
  if ((uVar3 < max) && (cVar1 = -1, cVar4 <= cVar2)) {
    cVar1 = 1;
  }
  return cVar1;
}


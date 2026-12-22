
c_int strcmp(c_char *a,c_char *b)

{
  c_int cVar1;
  c_char cVar2;
  long lVar3;
  c_char cVar4;
  
                    /* Unresolved local var: usize i@[???] */
  cVar1 = 0;
  if (a != b) {
    cVar2 = *a;
    cVar4 = *b;
    if (cVar2 == cVar4) {
      lVar3 = 0;
      do {
        if (lVar3 == -1 || cVar2 == 0) {
          return 0;
        }
        cVar4 = b[1];
        cVar2 = a[1];
        b = b + 1;
        a = a + 1;
        lVar3 = lVar3 + 1;
      } while (cVar2 == cVar4);
      if (lVar3 == -1) {
        return 0;
      }
    }
    cVar1 = 1;
    if (cVar2 < cVar4) {
      cVar1 = -1;
    }
  }
  return cVar1;
}


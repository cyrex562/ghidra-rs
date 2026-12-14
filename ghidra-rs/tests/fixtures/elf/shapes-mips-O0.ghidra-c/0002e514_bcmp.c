
c_int bcmp(u8 *vl,u8 *vr,usize n)

{
  while( true ) {
                    /* Unresolved local var: usize index@[???] */
    if (n == 0) {
      return 0;
    }
    if (*vl != *vr) break;
    vl = vl + 1;
    n = n - 1;
    vr = vr + 1;
  }
  return 1;
}


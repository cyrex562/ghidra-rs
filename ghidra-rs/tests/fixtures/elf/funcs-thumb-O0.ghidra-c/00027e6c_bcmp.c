
c_int bcmp(u8 *vl,u8 *vr,usize n)

{
                    /* Unresolved local var: usize index@[???] */
  if (n == 0) {
    return 0;
  }
  do {
    if (*vl != *vr) {
      return 1;
    }
    n = n - 1;
    vr = vr + 1;
    vl = vl + 1;
  } while (n != 0);
  return 0;
}


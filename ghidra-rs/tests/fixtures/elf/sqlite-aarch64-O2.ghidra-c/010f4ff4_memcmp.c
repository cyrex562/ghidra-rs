
c_int memcmp(u8 *vl,u8 *vr,usize n)

{
                    /* Unresolved local var: usize i@[???] */
  if (n == 0) {
    return 0;
  }
  do {
                    /* Unresolved local var: c_int compared@[???] */
    if ((uint)*vl - (uint)*vr != 0) {
      return (uint)*vl - (uint)*vr;
    }
    n = n - 1;
    vl = vl + 1;
    vr = vr + 1;
  } while (n != 0);
  return 0;
}


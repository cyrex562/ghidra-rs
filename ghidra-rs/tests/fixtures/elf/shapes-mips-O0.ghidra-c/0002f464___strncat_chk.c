
u8 * __strncat_chk(u8 *dest,u8 *src,usize n,usize dest_n)

{
  bool bVar1;
  u8 *in_v0;
  uint uVar2;
  
                    /* Unresolved local var: usize avail@[???]
                       Unresolved local var: usize dest_end@[???]
                       Unresolved local var: usize i@[???] */
  if (dest_n != 0) {
    in_v0 = dest;
    do {
      if (*in_v0 == 0) goto LAB_0002f49c;
      dest_n = dest_n - 1;
      in_v0 = in_v0 + 1;
    } while (dest_n != 0);
  }
  trap(0);
LAB_0002f49c:
  if (n != 0) {
    uVar2 = 0;
    do {
      if (src[uVar2] == 0) goto LAB_0002f4f0;
      in_v0[uVar2] = src[uVar2];
      bVar1 = dest_n - 1 != uVar2;
      uVar2 = uVar2 + 1;
    } while ((bVar1) && (uVar2 < n));
    if (dest_n != uVar2) goto LAB_0002f4f0;
    trap(0);
  }
  uVar2 = 0;
LAB_0002f4f0:
  in_v0[uVar2] = 0;
  return dest;
}


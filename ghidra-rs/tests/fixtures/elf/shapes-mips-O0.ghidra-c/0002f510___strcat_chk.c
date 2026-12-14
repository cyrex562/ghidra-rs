
/* WARNING: Removing unreachable block (ram,0x0002f61c) */
/* WARNING: Removing unreachable block (ram,0x0002f5ac) */
/* WARNING: Removing unreachable block (ram,0x0002f5b4) */
/* WARNING: Removing unreachable block (ram,0x0002f5dc) */
/* WARNING: Removing unreachable block (ram,0x0002f5c0) */
/* WARNING: Removing unreachable block (ram,0x0002f5d4) */
/* WARNING: Removing unreachable block (ram,0x0002f5ec) */
/* WARNING: Removing unreachable block (ram,0x0002f5f4) */
/* WARNING: Removing unreachable block (ram,0x0002f638) */
/* WARNING: Removing unreachable block (ram,0x0002f640) */
/* WARNING: Removing unreachable block (ram,0x0002f64c) */
/* WARNING: Removing unreachable block (ram,0x0002f660) */
/* WARNING: Removing unreachable block (ram,0x0002f664) */
/* WARNING: Removing unreachable block (ram,0x0002f668) */
/* WARNING: Removing unreachable block (ram,0x0002f670) */

u8 * __strcat_chk(u8 *dest,u8 *src,usize dest_n)

{
  u8 *in_v0;
  u8 in_v1;
  
                    /* Unresolved local var: usize avail@[DW_OP_reg6(a2)]
                       Unresolved local var: usize dest_end@[???]
                       Unresolved local var: usize i@[???] */
  if (dest_n != 0) {
    in_v0 = dest;
    do {
      if (*in_v0 == 0) goto LAB_0002f55c;
      dest_n = dest_n - 1;
      in_v0 = in_v0 + 1;
    } while (dest_n != 0);
  }
  trap(0);
  do {
    *in_v0 = in_v1;
    src = src + 1;
    dest_n = dest_n - 1;
    in_v0 = in_v0 + 1;
    if (dest_n == 0) {
      trap(0);
      return dest;
    }
LAB_0002f55c:
    in_v1 = *src;
  } while (in_v1 != 0);
  *in_v0 = 0;
  return dest;
}


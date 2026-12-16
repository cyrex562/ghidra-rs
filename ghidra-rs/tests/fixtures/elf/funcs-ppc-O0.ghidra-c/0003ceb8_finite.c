
/* WARNING: Unknown calling convention */

c_int finite(f64 x)

{
  uint local_10;
  
                    /* Unresolved local var: u64 remove_sign@[???] */
  return (c_int)(((uint)((ulonglong)x >> 0x34) & 0x7ff) < 0x7ff);
}


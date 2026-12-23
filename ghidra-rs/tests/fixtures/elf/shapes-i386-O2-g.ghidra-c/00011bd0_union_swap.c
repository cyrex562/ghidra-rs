
/* WARNING: Unknown calling convention */

uint union_swap(uint v)

{
                    /* Unresolved local var: word w@[???]
                       Unresolved local var: uchar t@[???] */
  return v >> 0x18 | (v & 0xff0000) >> 8 | (v & 0xff00) << 8 | v << 0x18;
}


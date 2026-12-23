
/* WARNING: Unknown calling convention */

uint flags_pack(int ready,int mode,int count)

{
                    /* Unresolved local var: flags f@[???] */
  return (count & 0xfffU) << 4 | (ready & 1U) + (mode & 7U) * 2;
}


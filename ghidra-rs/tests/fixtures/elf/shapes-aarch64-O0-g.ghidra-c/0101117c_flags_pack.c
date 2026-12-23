
/* WARNING: Removing unreachable block (ram,0x01011234) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint flags_pack(int ready,int mode,int count)

{
                    /* Unresolved local var: flags f@[???] */
  return (ready & 1U) + (mode & 7U) * 2 + (count & 0xfffU) * 0x10;
}


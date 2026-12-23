
uint flags_pack(int ready,int mode,int count)

{
                    /* Unresolved local var: flags f@[???] */
  return ready & 1U | (mode & 7U) << 1 | (count & 0xfffU) << 4;
}


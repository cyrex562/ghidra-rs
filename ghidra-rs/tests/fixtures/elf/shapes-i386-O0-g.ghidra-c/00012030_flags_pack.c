
/* WARNING: Unknown calling convention */

uint flags_pack(int ready,int mode,int count)

{
  int in_GS_OFFSET;
  flags f;
  
  if (*(int *)(in_GS_OFFSET + 0x14) != *(int *)(in_GS_OFFSET + 0x14)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return (ready & 1U) + (mode & 7U) * 2 | (count & 0xfffU) << 4;
}


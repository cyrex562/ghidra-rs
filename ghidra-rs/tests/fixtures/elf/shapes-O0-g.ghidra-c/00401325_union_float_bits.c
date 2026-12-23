
float union_float_bits(uint v)

{
  long in_FS_OFFSET;
  uint v_local;
  word w;
  
  if (*(long *)(in_FS_OFFSET + 0x28) != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return (float)v + (float)v;
}


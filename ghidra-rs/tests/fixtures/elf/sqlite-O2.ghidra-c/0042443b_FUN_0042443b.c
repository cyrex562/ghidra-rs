
void FUN_0042443b(void)

{
  long in_FS_OFFSET;
  long in_stack_00000028;
  
  if (in_stack_00000028 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


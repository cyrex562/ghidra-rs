
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __stack_chk_fail(void)

{
  uRam00000000 = 0;
  return;
}


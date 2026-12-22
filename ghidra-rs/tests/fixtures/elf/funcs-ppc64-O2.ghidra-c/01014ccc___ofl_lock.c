
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

FILE ** __ofl_lock(void)

{
  long in_r12;
  
  FUN_010150f8(in_r12 + 0x2140c);
  return (FILE **)(in_r12 + 0x21414);
}


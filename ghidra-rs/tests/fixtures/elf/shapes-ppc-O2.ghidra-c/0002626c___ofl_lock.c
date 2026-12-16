
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

FILE ** __ofl_lock(void)

{
  __lock(ofl_lock);
  return (FILE **)&ofl_head;
}



/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __ofl_unlock(void)

{
  __unlock(ofl_lock);
  return;
}


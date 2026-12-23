
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void ___stdio_exit_needed(void)

{
  FILE **ppFVar1;
  FILE *f;
  
                    /* local function entry for global function __stdio_exit_needed at
                       {@address 01014f9c} */
  ppFVar1 = ___ofl_lock();
  for (f = *ppFVar1; f != (FILE *)0x0; f = f->next) {
    _close_file(f);
  }
  _close_file(_DAT_0102e470);
  _close_file(_DAT_0102de40);
  _close_file(_DAT_0102e470);
  return;
}


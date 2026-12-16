
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __stdio_exit(void)

{
  FILE *f;
  FILE **ppFVar1;
  
                    /* Unresolved local var: FILE * f@[???] */
  ppFVar1 = __ofl_lock();
  for (f = *ppFVar1; f != (FILE *)0x0; f = f->next) {
    close_file(f);
  }
  close_file(dummy_file);
  close_file(__stdout_used);
  close_file(dummy_file);
  return;
}


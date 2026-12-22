
/* WARNING: Control flow encountered bad instruction data */

void FUN_ram_01011fc0(size_t param_1)

{
  void *__ptr;
  
  __ptr = malloc(param_1);
  free(__ptr);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


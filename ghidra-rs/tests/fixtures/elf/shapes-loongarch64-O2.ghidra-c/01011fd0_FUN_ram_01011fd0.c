
/* WARNING: Control flow encountered bad instruction data */

void FUN_ram_01011fd0(void *param_1)

{
  free(param_1);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


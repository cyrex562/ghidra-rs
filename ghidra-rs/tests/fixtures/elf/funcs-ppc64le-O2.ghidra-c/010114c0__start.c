
/* WARNING: Control flow encountered bad instruction data */

void _start(void)

{
  undefined1 uStack0000000000000000;
  
  __start_c((long *)&uStack0000000000000000);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


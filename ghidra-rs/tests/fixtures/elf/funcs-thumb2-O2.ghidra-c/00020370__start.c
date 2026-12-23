
void processEntry _start(undefined4 param_1,undefined4 param_2,undefined1 param_3)

{
  __libc_start_main(main + 1,param_2,&param_3,0,0,param_1);
                    /* WARNING: Subroutine does not return */
  abort();
}



void _start(undefined8 param_1)

{
  undefined8 in_stack_00000000;
  undefined1 uStack0000000000000008;
  
  __libc_start_main(main,in_stack_00000000,&uStack0000000000000008,__libc_csu_init,__libc_csu_fini,
                    param_1);
                    /* WARNING: Subroutine does not return */
  abort();
}


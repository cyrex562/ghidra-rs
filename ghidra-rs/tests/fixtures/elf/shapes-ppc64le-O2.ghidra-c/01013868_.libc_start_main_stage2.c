
int _libc_start_main_stage2(_func_int_int_char_ptr_ptr_char_ptr_ptr *main,int argc,char **argv)

{
  int code;
  
                    /* local function entry for global function libc_start_main_stage2 at
                       {@address 01013860} */
  ___libc_start_init();
  code = (*main)(argc,argv,argv + (long)argc + 1);
                    /* WARNING: Subroutine does not return */
  _exit(code);
}


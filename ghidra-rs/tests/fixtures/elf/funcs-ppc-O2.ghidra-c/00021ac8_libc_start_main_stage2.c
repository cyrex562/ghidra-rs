
int libc_start_main_stage2(_func_int_int_char_ptr_ptr_char_ptr_ptr *main,int argc,char **argv)

{
  int code;
  
                    /* Unresolved local var: char * * envp@[???] */
  libc_start_init();
  code = (*main)(argc,argv,argv + argc + 1);
                    /* WARNING: Subroutine does not return */
  exit(code);
}


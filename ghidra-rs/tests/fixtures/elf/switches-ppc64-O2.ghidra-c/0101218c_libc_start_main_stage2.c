
int libc_start_main_stage2(_func_int_int_char_ptr_ptr_char_ptr_ptr *main,int argc,char **argv)

{
                    /* Unresolved local var: char * * envp@[???] */
  FUN_01012050();
  (*main)(argc,argv,argv + (long)argc + 1);
                    /* WARNING: Subroutine does not return */
  FUN_01012674();
}



int __libc_start_main(_func_int_int_char_ptr_ptr_char_ptr_ptr *main,int argc,char **argv,
                     _func_void_varargs *init_dummy,_func_void_varargs *fini_dummy,
                     _func_void_varargs *ldso_dummy)

{
  int iVar1;
  long in_r12;
  
                    /* Unresolved local var: char * * envp@[???]
                       Unresolved local var: lsm2_fn * stage2@[???] */
  FUN_010119b4(argv + (long)argc + 1,*argv);
  iVar1 = (*(code *)(in_r12 + 0x98))(main,(long)argc,argv);
  return iVar1;
}


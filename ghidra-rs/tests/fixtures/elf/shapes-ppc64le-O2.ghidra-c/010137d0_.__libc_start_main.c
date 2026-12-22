
int ___libc_start_main(_func_int_int_char_ptr_ptr_char_ptr_ptr *main,int argc,char **argv,
                      _func_void_varargs *init_dummy,_func_void_varargs *fini_dummy,
                      _func_void_varargs *ldso_dummy)

{
  int iVar1;
  
                    /* local function entry for global function __libc_start_main at
                       {@address 010137c8} */
  ___init_libc(argv + (long)argc + 1,*argv);
  iVar1 = (*(code *)&SUB_0100b868)(main,(long)argc,argv);
  return iVar1;
}


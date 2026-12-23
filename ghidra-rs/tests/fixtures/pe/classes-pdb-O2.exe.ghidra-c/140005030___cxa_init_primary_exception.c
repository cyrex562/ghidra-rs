
__cxa_exception * __cdecl
__cxa_init_primary_exception(void *param_1,type_info *param_2,_func___cdecl_void_void_ptr *param_3)

{
  _func___cdecl_void *p_Var1;
  
  *(undefined8 *)((longlong)param_1 + -0x98) = 0;
  p_Var1 = std::get_unexpected();
  *(_func___cdecl_void **)((longlong)param_1 + -0x80) = p_Var1;
  p_Var1 = std::get_terminate();
  *(_func___cdecl_void **)((longlong)param_1 + -0x78) = p_Var1;
  *(type_info **)((longlong)param_1 + -0x90) = param_2;
  *(_func___cdecl_void_void_ptr **)((longlong)param_1 + -0x88) = param_3;
  *(undefined8 *)((longlong)param_1 + -0x40) = 0x434c4e47432b2b00;
  *(code **)((longlong)param_1 + -0x38) = __cxxabiv1::exception_cleanup_func;
  return (__cxa_exception *)((longlong)param_1 + -0xa0);
}


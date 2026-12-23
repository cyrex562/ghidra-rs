
void __cdecl __cxa_call_unexpected(void *param_1)

{
  bool bVar1;
  _func___cdecl_void *p_Var2;
  
  if (param_1 == (void *)0x0) {
    __cxa_begin_catch((void *)0x0);
                    /* WARNING: Subroutine does not return */
    std::terminate();
  }
  __cxa_begin_catch(param_1);
  bVar1 = __cxxabiv1::__isOurExceptionClass(param_1);
  if (bVar1) {
    p_Var2 = *(_func___cdecl_void **)((longlong)param_1 + -0x40);
  }
  else {
    std::get_terminate();
    p_Var2 = std::get_unexpected();
  }
                    /* WARNING: Subroutine does not return */
  std::__unexpected(p_Var2);
}



void __cdecl __cxa_throw(void *param_1,type_info *param_2,_func___cdecl_void_void_ptr *param_3)

{
  __cxa_eh_globals *p_Var1;
  __cxa_exception *p_Var2;
  
  p_Var1 = __cxa_get_globals();
  p_Var1->uncaughtExceptions = p_Var1->uncaughtExceptions + 1;
  p_Var2 = __cxa_init_primary_exception(param_1,param_2,param_3);
  p_Var2->referenceCount = 1;
  _Unwind_RaiseException(&p_Var2->unwindHeader);
                    /* WARNING: Subroutine does not return */
  __cxxabiv1::failed_throw(p_Var2);
}



_func___cdecl_void * __cdecl std::set_new_handler(_func___cdecl_void *param_1)

{
  _func___cdecl_void *p_Var1;
  
  p_Var1 = __cxa_new_handler;
  LOCK();
  __cxa_new_handler = param_1;
  UNLOCK();
  return p_Var1;
}


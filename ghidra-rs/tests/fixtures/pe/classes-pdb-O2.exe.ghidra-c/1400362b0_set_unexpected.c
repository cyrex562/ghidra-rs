
_func___cdecl_void * __cdecl std::set_unexpected(_func___cdecl_void *param_1)

{
  _func___cdecl_void *p_Var1;
  code *pcVar2;
  
  p_Var1 = __cxa_unexpected_handler;
  pcVar2 = demangling_unexpected_handler;
  if (param_1 != (_func___cdecl_void *)0x0) {
    pcVar2 = param_1;
  }
  LOCK();
  __cxa_unexpected_handler = pcVar2;
  UNLOCK();
  return p_Var1;
}


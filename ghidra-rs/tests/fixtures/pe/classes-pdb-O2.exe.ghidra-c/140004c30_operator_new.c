
void * __cdecl operator_new(ulong64 param_1)

{
  void *pvVar1;
  _func___cdecl_void *p_Var2;
  bad_alloc *this;
  
  while( true ) {
    pvVar1 = malloc(param_1 + (param_1 == 0));
    if (pvVar1 != (void *)0x0) {
      return pvVar1;
    }
    p_Var2 = std::get_new_handler();
    if (p_Var2 == (_func___cdecl_void *)0x0) break;
    (*p_Var2)();
  }
  this = __cxa_allocate_exception(8);
  std::bad_alloc::bad_alloc(this);
                    /* WARNING: Subroutine does not return */
  __cxa_throw(this,(type_info *)&_ZTISt9bad_alloc,std::exception::~exception);
}


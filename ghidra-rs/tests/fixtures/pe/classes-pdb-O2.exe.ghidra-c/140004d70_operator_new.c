
void * __cdecl operator_new(ulong64 param_1,align_val_t param_2)

{
  void *pvVar1;
  _func___cdecl_void *p_Var2;
  bad_alloc *this;
  size_t _Size;
  align_val_t _Alignment;
  
  _Size = param_1 + (param_1 == 0);
  _Alignment = 8;
  if (8 < param_2) {
    _Alignment = param_2;
  }
  pvVar1 = _aligned_malloc(_Size,_Alignment);
  while( true ) {
    if (pvVar1 != (void *)0x0) {
      return pvVar1;
    }
    p_Var2 = std::get_new_handler();
    if (p_Var2 == (_func___cdecl_void *)0x0) break;
    (*p_Var2)();
    pvVar1 = _aligned_malloc(_Size,_Alignment);
  }
  this = __cxa_allocate_exception(8);
  std::bad_alloc::bad_alloc(this);
                    /* WARNING: Subroutine does not return */
  __cxa_throw(this,(type_info *)&_ZTISt9bad_alloc,std::exception::~exception);
}


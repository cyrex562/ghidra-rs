
/* WARNING: Enum "<unnamed-tag_00001AF0>": Some values do not have unique names */

<unnamed_tag_00001AF0> __cdecl
unwind_phase2_forced
          (unw_context_t *param_1,_Unwind_Exception *param_2,
          _func___cdecl_<unnamed_tag_00001AF0>_int_<unnamed_tag_000015F9>_ulong64__Unwind_Exception_ptr__Unwind_Context_ptr_void_ptr
          *param_3,void *param_4)

{
  int iVar1;
  <unnamed_tag_00001AF0> <Var2;
  _Unwind_Context local_6d8 [1632];
  unw_proc_info_t local_78;
  
  __unw_init_local((unw_cursor_t *)local_6d8,param_1);
  iVar1 = __unw_step((unw_cursor_t *)local_6d8);
  if (0 < iVar1) {
    do {
      <Var2 = __unw_get_proc_info((unw_cursor_t *)local_6d8,&local_78);
      if (<Var2 != _URC_NO_REASON) {
        return <Var2;
      }
      <Var2 = (*param_3)(1,_UA_FORCE_UNWIND|_UA_CLEANUP_PHASE,param_2->exception_class,param_2,
                         local_6d8,param_4);
      if (<Var2 != _URC_NO_REASON) {
        return <Var2;
      }
      if ((code *)local_78.handler != (code *)0x0) {
        <Var2 = (*(code *)local_78.handler)(1,10,param_2->exception_class,param_2,local_6d8);
        if (<Var2 == _URC_INSTALL_CONTEXT) {
          __unw_resume((unw_cursor_t *)local_6d8);
        }
        else if (<Var2 != _URC_CONTINUE_UNWIND) {
          if (<Var2 != _URC_END_OF_STACK) {
            return <Var2;
          }
          break;
        }
      }
      iVar1 = __unw_step((unw_cursor_t *)local_6d8);
    } while (0 < iVar1);
  }
  <Var2 = (*param_3)(1,_UA_END_OF_STACK|_UA_FORCE_UNWIND|_UA_CLEANUP_PHASE,param_2->exception_class,
                     param_2,local_6d8,param_4);
  return <Var2;
}


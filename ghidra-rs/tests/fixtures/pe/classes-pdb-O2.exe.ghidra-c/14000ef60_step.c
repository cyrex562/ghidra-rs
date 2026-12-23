
int __thiscall
libunwind::UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64>::step
          (UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *this,bool param_1
          )

{
  longlong lVar1;
  uint uVar2;
  _func___cdecl__EXCEPTION_DISPOSITION__EXCEPTION_RECORD_ptr_void_ptr__CONTEXT_ptr_void_ptr *p_Var3;
  code *pcVar4;
  
  uVar2 = 0;
  if (this->_unwindInfoMissing == false) {
    p_Var3 = (_func___cdecl__EXCEPTION_DISPOSITION__EXCEPTION_RECORD_ptr_void_ptr__CONTEXT_ptr_void_ptr
              *)RtlVirtualUnwind(2,(this->_dispContext).ImageBase,(this->_dispContext).ControlPc,
                                 (PRUNTIME_FUNCTION)(this->_dispContext).FunctionEntry,
                                 (PCONTEXT)(this->_dispContext).ContextRecord,
                                 &(this->_dispContext).HandlerData,
                                 &(this->_dispContext).EstablisherFrame,
                                 (PKNONVOLATILE_CONTEXT_POINTERS)0x0);
    (this->_dispContext).LanguageHandler = p_Var3;
    lVar1 = this->_padding_;
    (this->_info).lsda = (ulong64)(this->_dispContext).HandlerData;
    pcVar4 = __libunwind_seh_personality;
    if (p_Var3 == (_func___cdecl__EXCEPTION_DISPOSITION__EXCEPTION_RECORD_ptr_void_ptr__CONTEXT_ptr_void_ptr
                   *)0x0) {
      pcVar4 = (code *)0x0;
    }
    (this->_info).handler = (ulong64)pcVar4;
    (**(code **)(lVar1 + 0x68))(this,1);
    uVar2 = this->_unwindInfoMissing ^ 1;
  }
  return uVar2;
}


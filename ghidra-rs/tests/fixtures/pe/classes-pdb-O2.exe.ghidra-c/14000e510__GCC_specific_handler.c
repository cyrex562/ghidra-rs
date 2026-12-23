
/* WARNING: Enum "<unnamed-tag_00001AF0>": Some values do not have unique names */

_EXCEPTION_DISPOSITION __cdecl
_GCC_specific_handler
          (_EXCEPTION_RECORD *param_1,void *param_2,_CONTEXT *param_3,_DISPATCHER_CONTEXT *param_4,
          _func___cdecl_<unnamed_tag_00001AF0>_int_<unnamed_tag_000015F9>_ulong64__Unwind_Exception_ptr__Unwind_Context_ptr
          *param_5)

{
  <unnamed_tag_00001AF0> <Var1;
  _iobuf *p_Var2;
  FILE *_File;
  code *pcVar3;
  _Unwind_Exception *ReturnValue;
  UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *this;
  <unnamed_tag_000015F9> <Var4;
  _CONTEXT *ContextRecord;
  _UNWIND_HISTORY_TABLE *HistoryTable;
  _CONTEXT local_b88;
  UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> local_6b8;
  _Unwind_Exception *local_50;
  PVOID local_48;
  
  if (param_1->ExceptionCode != 0x20474343) {
    if ((param_1->ExceptionCode == 0x21474343) && ((param_1->ExceptionFlags & 0x20) != 0)) {
      param_4->ContextRecord->Rdx = param_1->ExceptionInformation[3];
    }
    return ExceptionContinueSearch;
  }
  ReturnValue = (_Unwind_Exception *)param_1->ExceptionInformation[0];
  if ((((param_1->ExceptionFlags & 0x66) == 0) && (1 < param_1->NumberParameters)) &&
     (this = (UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *)
             param_1->ExceptionInformation[1],
     this != (UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *)0x0)) {
    <Var4 = (<unnamed_tag_000015F9>)param_1->ExceptionInformation[2];
  }
  else {
    local_6b8._padding_ = (longlong)&PTR__AbstractUnwindCursor_140056fa0;
    local_6b8._addressSpace = &libunwind::LocalAddressSpace::sThisAddressSpace;
    local_6b8._dispContext.HistoryTable = &local_6b8._histTable;
    local_6b8._dispContext.ContextRecord = &local_6b8._msContext;
    local_6b8._info.start_ip = 0;
    local_6b8._info.end_ip = 0;
    local_6b8._info.lsda = 0;
    local_6b8._info.handler = 0;
    local_6b8._info.gp = 0;
    local_6b8._info.flags = 0;
    local_6b8._info.format = 0;
    local_6b8._info.unwind_info_size = 0;
    local_6b8._info.unwind_info = 0;
    local_6b8._info.extra = 0;
    local_6b8._dispContext.ControlPc = 0;
    local_6b8._dispContext.ImageBase = 0;
    local_6b8._dispContext.FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._dispContext.EstablisherFrame = 0;
    local_6b8._dispContext.TargetIp = 0;
    local_6b8._dispContext.LanguageHandler =
         (_func___cdecl__EXCEPTION_DISPOSITION__EXCEPTION_RECORD_ptr_void_ptr__CONTEXT_ptr_void_ptr
          *)0x0;
    local_6b8._dispContext.HandlerData = (void *)0x0;
    local_6b8._dispContext.ScopeIndex = 0;
    local_6b8._dispContext.Fill0 = 0;
    local_6b8._histTable.Count = 0;
    local_6b8._histTable.LocalHint = '\0';
    local_6b8._histTable.GlobalHint = '\0';
    local_6b8._histTable.Search = '\0';
    local_6b8._histTable.Once = '\0';
    local_6b8._histTable.LowAddress = 0;
    local_6b8._histTable.HighAddress = 0;
    local_6b8._histTable.Entry[0].ImageBase = 0;
    local_6b8._histTable.Entry[0].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._histTable.Entry[1].ImageBase = 0;
    local_6b8._histTable.Entry[1].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._histTable.Entry[2].ImageBase = 0;
    local_6b8._histTable.Entry[2].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._histTable.Entry[3].ImageBase = 0;
    local_6b8._histTable.Entry[3].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._histTable.Entry[4].ImageBase = 0;
    local_6b8._histTable.Entry[4].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._histTable.Entry[5].ImageBase = 0;
    local_6b8._histTable.Entry[5].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._histTable.Entry[6].ImageBase = 0;
    local_6b8._histTable.Entry[6].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._histTable.Entry[7].ImageBase = 0;
    local_6b8._histTable.Entry[7].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._histTable.Entry[8].ImageBase = 0;
    local_6b8._histTable.Entry[8].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._histTable.Entry[9].ImageBase = 0;
    local_6b8._histTable.Entry[9].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._histTable.Entry[10].ImageBase = 0;
    local_6b8._histTable.Entry[10].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
    local_6b8._histTable.Entry[0xb].ImageBase._0_1_ = 0;
    local_6b8._histTable.Entry[0xb].ImageBase._1_7_ = 0;
    local_6b8._histTable.Entry[0xb].FunctionEntry._0_1_ = 0;
    local_6b8._1617_8_ = 0;
    memcpyFast((uchar *)local_6b8._dispContext.ContextRecord,(uchar *)param_4->ContextRecord,0x4d0);
    this = &local_6b8;
    libunwind::UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64>::
    setInfoBasedOnIPRegister(this,false);
    local_6b8._dispContext.ControlPc = param_4->ControlPc;
    local_6b8._dispContext.ImageBase = param_4->ImageBase;
    local_6b8._dispContext.FunctionEntry = param_4->FunctionEntry;
    local_6b8._dispContext.EstablisherFrame = param_4->EstablisherFrame;
    local_6b8._dispContext.TargetIp = param_4->TargetIp;
    local_6b8._dispContext.ContextRecord = param_4->ContextRecord;
    local_6b8._dispContext.LanguageHandler = param_4->LanguageHandler;
    local_6b8._info.lsda = (ulong64)param_4->HandlerData;
    local_6b8._dispContext.HistoryTable = param_4->HistoryTable;
    local_6b8._dispContext.ScopeIndex = param_4->ScopeIndex;
    local_6b8._dispContext.Fill0 = param_4->Fill0;
    local_6b8._info.handler = (ulong64)__libunwind_seh_personality;
    if (local_6b8._dispContext.LanguageHandler ==
        (_func___cdecl__EXCEPTION_DISPOSITION__EXCEPTION_RECORD_ptr_void_ptr__CONTEXT_ptr_void_ptr *
        )0x0) {
      local_6b8._info.handler = 0;
    }
    local_6b8._dispContext.HandlerData = (void *)local_6b8._info.lsda;
    __unw_set_reg((unw_cursor_t *)this,-1,param_4->ControlPc);
    if ((param_1->ExceptionFlags & 0x66) == 0) {
      <Var4 = (uint)(1 < param_1->NumberParameters) * 9 + _UA_SEARCH_PHASE;
    }
    else {
      <Var4 = (uint)((void *)param_1->ExceptionInformation[1] == param_2) * 4 + _UA_CLEANUP_PHASE;
    }
  }
  <Var1 = (*param_5)(1,<Var4,ReturnValue->exception_class,ReturnValue,(_Unwind_Context *)this);
  pcVar3 = __acrt_iob_func_exref;
  if (<Var1 == _URC_HANDLER_FOUND) {
    if (1 < param_1->NumberParameters) {
      return 4;
    }
    if ((param_1->ExceptionFlags & 0x66) != 0) {
      p_Var2 = (_iobuf *)__acrt_iob_func(2);
      goto LAB_14000e902;
    }
    ReturnValue->private_[1] = (ulong64)param_2;
    param_1->NumberParameters = 4;
    param_1->ExceptionInformation[1] = (ulong64)param_2;
    local_48 = (PVOID)param_4->ControlPc;
    ContextRecord = param_4->ContextRecord;
    HistoryTable = param_4->HistoryTable;
  }
  else {
    if (<Var1 != _URC_INSTALL_CONTEXT) {
      if (<Var1 != _URC_CONTINUE_UNWIND) {
        return ExceptionContinueExecution;
      }
      if ((<Var4 & _UA_HANDLER_FRAME) == 0) {
        return ExceptionContinueSearch;
      }
      p_Var2 = (_iobuf *)__acrt_iob_func(2);
      goto LAB_14000e902;
    }
    if ((param_1->ExceptionFlags & 0x66) == 0) {
      if (1 < param_1->NumberParameters) {
        return 4;
      }
      p_Var2 = (_iobuf *)__acrt_iob_func(2);
      goto LAB_14000e902;
    }
    ReturnValue->private_[2] = param_4->TargetIp;
    __unw_get_reg((unw_cursor_t *)&local_6b8,0,(ulong64 *)&local_50);
    __unw_get_reg((unw_cursor_t *)&local_6b8,1,ReturnValue->private_ + 3);
    __unw_get_reg((unw_cursor_t *)&local_6b8,-1,(ulong64 *)&local_48);
    param_1->ExceptionCode = 0x21474343;
    param_1->ExceptionInformation[2] = param_4->TargetIp;
    param_1->ExceptionInformation[3] = ReturnValue->private_[3];
    HistoryTable = param_4->HistoryTable;
    ContextRecord = &local_b88;
    ReturnValue = local_50;
  }
  RtlUnwindEx(param_2,local_48,(PEXCEPTION_RECORD)param_1,ReturnValue,(PCONTEXT)ContextRecord,
              (PUNWIND_HISTORY_TABLE)HistoryTable);
  pcVar3 = __acrt_iob_func_exref;
  p_Var2 = (_iobuf *)__acrt_iob_func(2);
LAB_14000e902:
  fprintf(p_Var2,"libunwind: %s - %s\n");
  _File = (FILE *)(*pcVar3)(2);
  fflush(_File);
                    /* WARNING: Subroutine does not return */
  abort();
}


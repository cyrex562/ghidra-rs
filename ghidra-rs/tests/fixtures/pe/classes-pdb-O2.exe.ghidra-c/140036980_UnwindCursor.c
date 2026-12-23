
void __thiscall
libunwind::UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64>::UnwindCursor
          (UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *this,
          unw_context_t *param_1,LocalAddressSpace *param_2)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  ulong64 uVar3;
  ulong64 uVar4;
  ulong64 uVar5;
  undefined1 auVar6 [16];
  ulong64 uVar7;
  ulong64 uVar8;
  ulong64 uVar9;
  ulong64 uVar10;
  ulong64 uVar11;
  ulong64 uVar12;
  ulong64 uVar13;
  ulong64 uVar14;
  ulong64 uVar15;
  ulong64 uVar16;
  
  this->_padding_ = (longlong)&PTR__AbstractUnwindCursor_140056fa0;
  this->_addressSpace = param_2;
  (this->_info).start_ip = 0;
  (this->_info).end_ip = 0;
  (this->_info).lsda = 0;
  (this->_info).handler = 0;
  (this->_info).gp = 0;
  (this->_info).flags = 0;
  (this->_info).format = 0;
  (this->_info).unwind_info_size = 0;
  (this->_info).unwind_info = 0;
  (this->_info).extra = 0;
  (this->_dispContext).ControlPc = 0;
  (this->_dispContext).ImageBase = 0;
  (this->_dispContext).FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_dispContext).EstablisherFrame = 0;
  (this->_dispContext).TargetIp = 0;
  (this->_dispContext).ContextRecord = (_CONTEXT *)0x0;
  (this->_dispContext).LanguageHandler =
       (_func___cdecl__EXCEPTION_DISPOSITION__EXCEPTION_RECORD_ptr_void_ptr__CONTEXT_ptr_void_ptr *)
       0x0;
  (this->_dispContext).HandlerData = (void *)0x0;
  (this->_dispContext).HistoryTable = (_UNWIND_HISTORY_TABLE *)0x0;
  (this->_dispContext).ScopeIndex = 0;
  (this->_dispContext).Fill0 = 0;
  (this->_histTable).Count = 0;
  (this->_histTable).LocalHint = '\0';
  (this->_histTable).GlobalHint = '\0';
  (this->_histTable).Search = '\0';
  (this->_histTable).Once = '\0';
  (this->_histTable).LowAddress = 0;
  (this->_histTable).HighAddress = 0;
  (this->_histTable).Entry[0].ImageBase = 0;
  (this->_histTable).Entry[0].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_histTable).Entry[1].ImageBase = 0;
  (this->_histTable).Entry[1].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_histTable).Entry[2].ImageBase = 0;
  (this->_histTable).Entry[2].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_histTable).Entry[3].ImageBase = 0;
  (this->_histTable).Entry[3].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_histTable).Entry[4].ImageBase = 0;
  (this->_histTable).Entry[4].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_histTable).Entry[5].ImageBase = 0;
  (this->_histTable).Entry[5].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_histTable).Entry[6].ImageBase = 0;
  (this->_histTable).Entry[6].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_histTable).Entry[7].ImageBase = 0;
  (this->_histTable).Entry[7].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_histTable).Entry[8].ImageBase = 0;
  (this->_histTable).Entry[8].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_histTable).Entry[9].ImageBase = 0;
  (this->_histTable).Entry[9].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_histTable).Entry[10].ImageBase = 0;
  (this->_histTable).Entry[10].FunctionEntry = (_RUNTIME_FUNCTION *)0x0;
  (this->_histTable).Entry[0xb].ImageBase = 0;
  *(undefined8 *)((longlong)&(this->_histTable).Entry[0xb].ImageBase + 1) = 0;
  *(undefined8 *)((longlong)&(this->_histTable).Entry[0xb].FunctionEntry + 1) = 0;
  (this->_dispContext).ContextRecord = &this->_msContext;
  (this->_dispContext).HistoryTable = &this->_histTable;
  uVar3 = param_1->data[0];
  uVar4 = param_1->data[1];
  uVar5 = param_1->data[0x10];
  uVar7 = param_1->data[2];
  uVar8 = param_1->data[3];
  auVar1 = *(undefined1 (*) [16])(param_1->data + 6);
  auVar2 = *(undefined1 (*) [16])(param_1->data + 4);
  uVar9 = param_1->data[8];
  uVar10 = param_1->data[9];
  uVar11 = param_1->data[10];
  uVar12 = param_1->data[0xb];
  uVar13 = param_1->data[0xc];
  uVar14 = param_1->data[0xd];
  uVar15 = param_1->data[0xe];
  uVar16 = param_1->data[0xf];
  RtlCaptureContext();
  (this->_msContext).ContextFlags = 0x10000b;
  (this->_msContext).Rax = uVar3;
  (this->_msContext).Rcx = uVar7;
  (this->_msContext).Rdx = uVar8;
  (this->_msContext).Rbx = uVar4;
  auVar6._8_4_ = auVar1._0_4_;
  auVar6._0_8_ = auVar1._8_8_;
  auVar6._12_4_ = auVar1._4_4_;
  (this->_msContext).Rsp = auVar1._8_8_;
  (this->_msContext).Rbp = auVar6._8_8_;
  auVar1._8_4_ = auVar2._0_4_;
  auVar1._0_8_ = auVar2._8_8_;
  auVar1._12_4_ = auVar2._4_4_;
  (this->_msContext).Rsi = auVar2._8_8_;
  (this->_msContext).Rdi = auVar1._8_8_;
  (this->_msContext).R8 = uVar9;
  (this->_msContext).R9 = uVar10;
  (this->_msContext).R10 = uVar11;
  (this->_msContext).R11 = uVar12;
  (this->_msContext).R12 = uVar13;
  (this->_msContext).R13 = uVar14;
  (this->_msContext).R14 = uVar15;
  (this->_msContext).R15 = uVar16;
  (this->_msContext).Rip = uVar5;
  return;
}


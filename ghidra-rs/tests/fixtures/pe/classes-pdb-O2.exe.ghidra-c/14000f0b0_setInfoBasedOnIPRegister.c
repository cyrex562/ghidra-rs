
void __thiscall
libunwind::UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64>::
setInfoBasedOnIPRegister
          (UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *this,bool param_1
          )

{
  ulong64 uVar1;
  longlong lVar2;
  PRUNTIME_FUNCTION p_Var3;
  ulonglong uVar4;
  ulong64 uVar5;
  void *pvVar6;
  undefined1 auVar7 [16];
  
  lVar2 = (**(code **)(this->_padding_ + 0x18))(this,0xffffffff);
  if (lVar2 != 0) {
    uVar5 = lVar2 - (ulonglong)param_1;
    p_Var3 = RtlLookupFunctionEntry
                       (uVar5 - 1,&(this->_dispContext).ImageBase,
                        (PUNWIND_HISTORY_TABLE)(this->_dispContext).HistoryTable);
    (this->_dispContext).FunctionEntry = (_RUNTIME_FUNCTION *)p_Var3;
    if (p_Var3 != (PRUNTIME_FUNCTION)0x0) {
      uVar1 = (this->_dispContext).ImageBase;
      (this->_info).gp = 0;
      (this->_info).flags = 0;
      (this->_info).format = 0;
      (this->_info).unwind_info_size = 0xc;
      (this->_info).unwind_info = (ulong64)p_Var3;
      (this->_info).extra = uVar1;
      uVar4._0_4_ = p_Var3->BeginAddress;
      uVar4._4_4_ = p_Var3->EndAddress;
      auVar7._8_4_ = (int)uVar1;
      auVar7._0_8_ = uVar1;
      auVar7._12_4_ = (int)(uVar1 >> 0x20);
      (this->_info).start_ip = uVar1 + (uVar4 & 0xffffffff);
      (this->_info).end_ip = auVar7._8_8_ + (uVar4 >> 0x20);
      if (uVar5 != (this->_dispContext).ControlPc) {
        if ((*(byte *)(uVar1 + p_Var3->UnwindData) & 0x18) == 0) {
          (this->_info).lsda = 0;
          (this->_info).handler = 0;
        }
        else {
          lVar2 = p_Var3->UnwindData + uVar1;
          uVar4 = (ulonglong)(*(byte *)(lVar2 + 2) + 1 & 0xfffffffe);
          pvVar6 = (void *)(lVar2 + uVar4 * 2 + 8);
          (this->_info).lsda = (ulong64)pvVar6;
          (this->_dispContext).HandlerData = pvVar6;
          uVar4 = (ulonglong)*(uint *)(lVar2 + 4 + uVar4 * 2);
          (this->_dispContext).LanguageHandler =
               (_func___cdecl__EXCEPTION_DISPOSITION__EXCEPTION_RECORD_ptr_void_ptr__CONTEXT_ptr_void_ptr
                *)(uVar1 + uVar4);
          if (uVar4 == 0) {
            (this->_info).handler = 0;
          }
          else {
            (this->_info).handler = (ulong64)__libunwind_seh_personality;
          }
        }
      }
      (this->_dispContext).ControlPc = uVar5;
      return;
    }
  }
  this->_unwindInfoMissing = true;
  return;
}


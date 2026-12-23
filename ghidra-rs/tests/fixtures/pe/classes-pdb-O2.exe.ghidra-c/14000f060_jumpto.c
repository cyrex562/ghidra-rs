
void __thiscall
libunwind::UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64>::jumpto
          (UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *this)

{
  code *pcVar1;
  
  RtlRestoreContext((PCONTEXT)&this->_msContext,(_EXCEPTION_RECORD *)0x0);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


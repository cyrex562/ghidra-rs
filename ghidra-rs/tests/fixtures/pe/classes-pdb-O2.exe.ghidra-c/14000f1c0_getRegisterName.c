
char * __thiscall
libunwind::UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64>::getRegisterName
          (UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *this,int param_1)

{
  if (param_1 + 2U < 0x23) {
    return &DAT_1400571b8 + *(int *)(&DAT_1400571b8 + (ulonglong)(param_1 + 2U) * 4);
  }
  return "unknown register";
}


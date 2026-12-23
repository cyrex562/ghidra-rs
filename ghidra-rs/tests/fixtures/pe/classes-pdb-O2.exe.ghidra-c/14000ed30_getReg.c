
ulong64 __thiscall
libunwind::UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64>::getReg
          (UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *this,int param_1)

{
  _iobuf *p_Var1;
  FILE *_File;
  
  if (0x12 < param_1 + 2U) {
    p_Var1 = (_iobuf *)__acrt_iob_func(2);
    fprintf(p_Var1,"libunwind: %s - %s\n");
    _File = (FILE *)__acrt_iob_func(2);
    fflush(_File);
                    /* WARNING: Subroutine does not return */
    abort();
  }
  return *(ulong64 *)
          ((longlong)((this->_msContext).field38_0x100.FltSave.FloatRegisters + -0x1d) +
          *(longlong *)(&DAT_140057120 + (ulonglong)(param_1 + 2U) * 8));
}


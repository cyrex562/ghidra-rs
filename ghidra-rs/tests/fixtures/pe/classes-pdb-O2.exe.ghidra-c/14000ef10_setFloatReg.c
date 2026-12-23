
void __thiscall
libunwind::UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64>::setFloatReg
          (UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *this,int param_1,
          double param_2)

{
  _iobuf *p_Var1;
  FILE *_File;
  undefined4 in_register_00000014;
  
  p_Var1 = (_iobuf *)__acrt_iob_func(2,CONCAT44(in_register_00000014,param_1));
  fprintf(p_Var1,"libunwind: %s - %s\n");
  _File = (FILE *)__acrt_iob_func(2);
  fflush(_File);
                    /* WARNING: Subroutine does not return */
  abort();
}


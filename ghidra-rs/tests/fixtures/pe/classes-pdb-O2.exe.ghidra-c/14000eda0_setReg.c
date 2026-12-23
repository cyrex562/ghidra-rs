
void __thiscall
libunwind::UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64>::setReg
          (UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *this,int param_1,
          ulong64 param_2)

{
  _iobuf *p_Var1;
  FILE *_File;
  
  switch(param_1) {
  case 0:
    (this->_msContext).Rax = param_2;
    break;
  case 1:
    (this->_msContext).Rdx = param_2;
    break;
  case 2:
    (this->_msContext).Rcx = param_2;
    break;
  case 3:
    (this->_msContext).Rbx = param_2;
    break;
  case 4:
    (this->_msContext).Rsi = param_2;
    break;
  case 5:
    (this->_msContext).Rdi = param_2;
    break;
  case 6:
    (this->_msContext).Rbp = param_2;
    break;
  case 8:
    (this->_msContext).R8 = param_2;
    break;
  case 9:
    (this->_msContext).R9 = param_2;
    break;
  case 10:
    (this->_msContext).R10 = param_2;
    break;
  case 0xb:
    (this->_msContext).R11 = param_2;
    break;
  case 0xc:
    (this->_msContext).R12 = param_2;
    break;
  case 0xd:
    (this->_msContext).R13 = param_2;
    break;
  case 0xe:
    (this->_msContext).R14 = param_2;
    break;
  case 0xf:
    (this->_msContext).R15 = param_2;
    break;
  case -2:
  case 7:
    (this->_msContext).Rsp = param_2;
    break;
  case -1:
  case 0x10:
    (this->_msContext).Rip = param_2;
    break;
  default:
    p_Var1 = (_iobuf *)__acrt_iob_func(2);
    fprintf(p_Var1,"libunwind: %s - %s\n");
    _File = (FILE *)__acrt_iob_func(2);
    fflush(_File);
                    /* WARNING: Subroutine does not return */
    abort();
  }
  return;
}


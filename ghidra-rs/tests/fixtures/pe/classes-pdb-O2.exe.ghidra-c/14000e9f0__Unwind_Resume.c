
void __cdecl _Unwind_Resume(_Unwind_Exception *param_1)

{
  _iobuf *p_Var1;
  FILE *_File;
  undefined4 in_XMM0_Da;
  undefined4 in_XMM0_Db;
  undefined8 in_XMM1_Qa;
  undefined8 in_XMM2_Qa;
  undefined8 in_XMM3_Qa;
  _CONTEXT local_658;
  _UNWIND_HISTORY_TABLE local_188;
  EXCEPTION_RECORD local_b0;
  
  if (param_1->private_[0] == 0) {
    local_b0.ExceptionRecord = (_EXCEPTION_RECORD *)0x0;
    local_b0.ExceptionAddress = (PVOID)0x0;
    local_b0.ExceptionInformation[4] = 0;
    local_b0.ExceptionInformation[5] = 0;
    local_b0.ExceptionInformation[6] = 0;
    local_b0.ExceptionInformation[7] = 0;
    local_b0.ExceptionInformation[8] = 0;
    local_b0.ExceptionInformation[9] = 0;
    local_b0.ExceptionInformation[10] = 0;
    local_b0.ExceptionInformation[0xb] = 0;
    local_b0.ExceptionInformation[0xc] = 0;
    local_b0.ExceptionInformation[0xd] = 0;
    local_b0.ExceptionInformation[0xe] = 0;
    local_188.Count = 0;
    local_188.LocalHint = '\0';
    local_188.GlobalHint = '\0';
    local_188.Search = '\0';
    local_188.Once = '\0';
    local_188.LowAddress = 0;
    local_188.HighAddress = 0;
    local_188.Entry[0].ImageBase = 0;
    local_188.Entry[0].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_188.Entry[1].ImageBase = 0;
    local_188.Entry[1].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_188.Entry[2].ImageBase = 0;
    local_188.Entry[2].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_188.Entry[3].ImageBase = 0;
    local_188.Entry[3].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_188.Entry[4].ImageBase = 0;
    local_188.Entry[4].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_188.Entry[5].ImageBase = 0;
    local_188.Entry[5].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_188.Entry[6].ImageBase = 0;
    local_188.Entry[6].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_188.Entry[7].ImageBase = 0;
    local_188.Entry[7].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_188.Entry[8].ImageBase = 0;
    local_188.Entry[8].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_188.Entry[9].ImageBase = 0;
    local_188.Entry[9].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_188.Entry[10].ImageBase = 0;
    local_188.Entry[10].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_188.Entry[0xb].ImageBase = 0;
    local_188.Entry[0xb].FunctionEntry = (PRUNTIME_FUNCTION)0x0;
    local_b0.ExceptionCode = 0x20474343;
    local_b0.ExceptionFlags = 1;
    local_b0.NumberParameters = 4;
    local_b0._28_4_ = 0;
    local_b0.ExceptionInformation[1] = param_1->private_[1];
    local_b0.ExceptionInformation[2] = param_1->private_[2];
    local_b0.ExceptionInformation[3] = param_1->private_[3];
    local_b0.ExceptionInformation[0] = (ULONG_PTR)param_1;
    RtlUnwindEx((PVOID)local_b0.ExceptionInformation[1],(PVOID)param_1->private_[2],&local_b0,
                param_1,&local_658,&local_188);
  }
  else {
    __unw_getcontext(CONCAT44(in_XMM0_Db,in_XMM0_Da),in_XMM1_Qa,in_XMM2_Qa,in_XMM3_Qa);
    unwind_phase2_forced
              ((unw_context_t *)&local_658,param_1,
               (_func___cdecl_<unnamed_tag_00001AF0>_int_<unnamed_tag_000015F9>_ulong64__Unwind_Exception_ptr__Unwind_Context_ptr_void_ptr
                *)param_1->private_[0],(void *)param_1->private_[4]);
  }
  p_Var1 = (_iobuf *)__acrt_iob_func(2);
  fprintf(p_Var1,"libunwind: %s - %s\n");
  _File = (FILE *)__acrt_iob_func(2);
  fflush(_File);
                    /* WARNING: Subroutine does not return */
  abort();
}


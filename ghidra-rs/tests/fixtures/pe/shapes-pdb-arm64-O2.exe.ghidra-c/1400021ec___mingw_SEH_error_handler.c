
_EXCEPTION_DISPOSITION
__mingw_SEH_error_handler(_EXCEPTION_RECORD *param_1,void *param_2,_CONTEXT *param_3,void *param_4)

{
  int iVar1;
  _EXCEPTION_RECORD *local_30;
  _CONTEXT *p_Stack_28;
  
  if ((((byte)param_1->ExceptionFlags >> 1 & 1) != 0) ||
     (local_30 = param_1, p_Stack_28 = param_3,
     iVar1 = _XcptFilter(param_1->ExceptionCode,&local_30), iVar1 == 0)) {
    return ExceptionContinueSearch;
  }
  if (iVar1 != -1) {
                    /* WARNING: Subroutine does not return */
    _exit(param_1->ExceptionCode);
  }
  return ExceptionContinueExecution;
}


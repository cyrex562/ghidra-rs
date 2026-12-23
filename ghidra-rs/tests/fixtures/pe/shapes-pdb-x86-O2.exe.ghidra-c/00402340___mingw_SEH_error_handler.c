
_EXCEPTION_DISPOSITION __cdecl
__mingw_SEH_error_handler(_EXCEPTION_RECORD *param_1,void *param_2,_CONTEXT *param_3,void *param_4)

{
  int iVar1;
  _EXCEPTION_DISPOSITION _Var2;
  _EXCEPTION_RECORD *local_14;
  _CONTEXT *local_10;
  
  _Var2 = ExceptionContinueSearch;
  if ((param_1->ExceptionFlags & 2) == 0) {
    local_14 = param_1;
    local_10 = param_3;
    iVar1 = __XcptFilter(param_1->ExceptionCode,&local_14);
    if (iVar1 != 0) {
      if (iVar1 != -1) {
                    /* WARNING: Subroutine does not return */
        __exit(param_1->ExceptionCode);
      }
      _Var2 = ExceptionContinueExecution;
    }
  }
  return _Var2;
}


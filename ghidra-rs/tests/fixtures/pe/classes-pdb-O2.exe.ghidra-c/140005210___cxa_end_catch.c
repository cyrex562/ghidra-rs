
void __cdecl __cxa_end_catch(void)

{
  ulong64 *puVar1;
  int iVar2;
  __cxa_eh_globals *p_Var3;
  __cxa_exception *p_Var4;
  __cxa_exception *p_Var5;
  
  p_Var3 = __cxa_get_globals_fast();
  p_Var4 = p_Var3->caughtExceptions;
  if (p_Var4 == (__cxa_exception *)0x0) {
    return;
  }
  if ((p_Var4->unwindHeader).exception_class >> 8 == 0x434c4e47432b2b) {
    iVar2 = p_Var4->handlerCount;
    if (-1 < iVar2) {
      p_Var4->handlerCount = iVar2 + -1;
      if (iVar2 + -1 != 0) {
        return;
      }
      p_Var3->caughtExceptions = p_Var4->nextException;
      p_Var5 = p_Var4;
      if ((char)(p_Var4->unwindHeader).exception_class == '\x01') {
        p_Var5 = (__cxa_exception *)(p_Var4->referenceCount - 0xa0);
        __cxxabiv1::__aligned_free_with_fallback(p_Var4);
      }
      LOCK();
      puVar1 = &p_Var5->referenceCount;
      *puVar1 = *puVar1 - 1;
      UNLOCK();
      if (*puVar1 != 0) {
        return;
      }
      if (p_Var5->exceptionDestructor != (_func___cdecl_void_void_ptr *)0x0) {
        (*p_Var5->exceptionDestructor)(p_Var5 + 1);
      }
      __cxxabiv1::__aligned_free_with_fallback(p_Var5);
      return;
    }
    p_Var4->handlerCount = iVar2 + 1;
    if (iVar2 + 1 != 0) {
      return;
    }
    p_Var4 = p_Var4->nextException;
  }
  else {
    _Unwind_DeleteException((_Unwind_Exception_conflict *)&p_Var4->unwindHeader);
    p_Var4 = (__cxa_exception *)0x0;
  }
  p_Var3->caughtExceptions = p_Var4;
  return;
}


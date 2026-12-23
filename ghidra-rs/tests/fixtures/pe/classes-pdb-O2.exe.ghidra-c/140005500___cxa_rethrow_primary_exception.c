
void __cdecl __cxa_rethrow_primary_exception(void *param_1)

{
  ulonglong uVar1;
  __cxa_exception *p_Var2;
  _func___cdecl_void *p_Var3;
  __cxa_eh_globals *p_Var4;
  int iVar5;
  
  if (param_1 != (void *)0x0) {
    p_Var2 = __cxxabiv1::__aligned_malloc_with_fallback(0xa0);
    if (p_Var2 == (__cxa_exception *)0x0) {
LAB_14000560b:
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    p_Var2->reserve = (void *)0x0;
    p_Var2->referenceCount = 0;
    (p_Var2->unwindHeader).private_[4] = 0;
    (p_Var2->unwindHeader).private_[5] = 0;
    (p_Var2->unwindHeader).private_[2] = 0;
    (p_Var2->unwindHeader).private_[3] = 0;
    (p_Var2->unwindHeader).private_[0] = 0;
    (p_Var2->unwindHeader).private_[1] = 0;
    (p_Var2->unwindHeader).exception_class = 0;
    (p_Var2->unwindHeader).exception_cleanup =
         (_func___cdecl_void_<unnamed_tag_000014E0>__Unwind_Exception_ptr *)0x0;
    p_Var2->catchTemp = (void *)0x0;
    p_Var2->adjustedPtr = (void *)0x0;
    p_Var2->actionRecord = (uchar *)0x0;
    p_Var2->languageSpecificData = (uchar *)0x0;
    p_Var2->nextException = (__cxa_exception *)0x0;
    p_Var2->handlerCount = 0;
    p_Var2->handlerSwitchValue = 0;
    p_Var2->unexpectedHandler = (_func___cdecl_void *)0x0;
    p_Var2->terminateHandler = (_func___cdecl_void *)0x0;
    p_Var2->exceptionType = (type_info *)0x0;
    p_Var2->exceptionDestructor = (_func___cdecl_void_void_ptr *)0x0;
    p_Var2->referenceCount = (ulong64)param_1;
    LOCK();
    *(longlong *)((longlong)param_1 + -0x98) = *(longlong *)((longlong)param_1 + -0x98) + 1;
    UNLOCK();
    p_Var2->exceptionType = *(type_info **)((longlong)param_1 + -0x90);
    p_Var3 = std::get_unexpected();
    p_Var2->unexpectedHandler = p_Var3;
    p_Var3 = std::get_terminate();
    p_Var2->terminateHandler = p_Var3;
    (p_Var2->unwindHeader).exception_class = 0x434c4e47432b2b01;
    p_Var4 = __cxa_get_globals();
    p_Var4->uncaughtExceptions = p_Var4->uncaughtExceptions + 1;
    (p_Var2->unwindHeader).exception_cleanup = dependent_exception_cleanup;
    _Unwind_RaiseException(&p_Var2->unwindHeader);
    uVar1 = (p_Var2->unwindHeader).exception_class;
    p_Var4 = __cxa_get_globals();
    if ((uVar1 & 0xffffffffffffff00) == 0x434c4e47432b2b00) {
      iVar5 = -p_Var2->handlerCount;
      if (iVar5 < 0) {
        iVar5 = p_Var2->handlerCount;
      }
      p_Var2->handlerCount = iVar5 + 1;
      if (p_Var2 != p_Var4->caughtExceptions) {
        p_Var2->nextException = p_Var4->caughtExceptions;
        p_Var4->caughtExceptions = p_Var2;
      }
      p_Var4->uncaughtExceptions = p_Var4->uncaughtExceptions - 1;
    }
    else {
      if (p_Var4->caughtExceptions != (__cxa_exception *)0x0) goto LAB_14000560b;
      p_Var4->caughtExceptions = p_Var2;
    }
  }
  return;
}


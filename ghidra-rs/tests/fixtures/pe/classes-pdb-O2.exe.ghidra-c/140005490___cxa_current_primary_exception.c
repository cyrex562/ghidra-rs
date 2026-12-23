
void * __cdecl __cxa_current_primary_exception(void)

{
  ulonglong uVar1;
  __cxa_eh_globals *p_Var2;
  __cxa_exception *p_Var3;
  
  p_Var2 = __cxa_get_globals_fast();
  if (((p_Var2 == (__cxa_eh_globals *)0x0) ||
      (p_Var3 = p_Var2->caughtExceptions, p_Var3 == (__cxa_exception *)0x0)) ||
     (uVar1 = (p_Var3->unwindHeader).exception_class, uVar1 >> 8 != 0x434c4e47432b2b)) {
    p_Var3 = (__cxa_exception *)0x0;
  }
  else {
    if ((char)uVar1 == '\x01') {
      p_Var3 = (__cxa_exception *)(p_Var3->referenceCount - 0xa0);
    }
    LOCK();
    p_Var3->referenceCount = p_Var3->referenceCount + 1;
    UNLOCK();
    p_Var3 = p_Var3 + 1;
  }
  return p_Var3;
}


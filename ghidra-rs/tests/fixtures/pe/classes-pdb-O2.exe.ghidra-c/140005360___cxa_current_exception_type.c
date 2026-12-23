
type_info * __cdecl __cxa_current_exception_type(void)

{
  __cxa_exception *p_Var1;
  __cxa_eh_globals *p_Var2;
  type_info *ptVar3;
  
  p_Var2 = __cxa_get_globals_fast();
  if (((p_Var2 == (__cxa_eh_globals *)0x0) ||
      (p_Var1 = p_Var2->caughtExceptions, p_Var1 == (__cxa_exception *)0x0)) ||
     ((p_Var1->unwindHeader).exception_class >> 8 != 0x434c4e47432b2b)) {
    ptVar3 = (type_info *)0x0;
  }
  else {
    ptVar3 = p_Var1->exceptionType;
  }
  return ptVar3;
}


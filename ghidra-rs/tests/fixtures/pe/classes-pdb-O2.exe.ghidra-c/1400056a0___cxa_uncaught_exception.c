
bool __cdecl __cxa_uncaught_exception(void)

{
  __cxa_eh_globals *p_Var1;
  bool bVar2;
  
  p_Var1 = __cxa_get_globals_fast();
  if (p_Var1 == (__cxa_eh_globals *)0x0) {
    bVar2 = false;
  }
  else {
    bVar2 = p_Var1->uncaughtExceptions != 0;
  }
  return bVar2;
}


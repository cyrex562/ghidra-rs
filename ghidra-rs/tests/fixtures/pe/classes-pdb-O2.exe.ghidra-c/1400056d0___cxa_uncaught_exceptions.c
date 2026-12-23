
uint __cdecl __cxa_uncaught_exceptions(void)

{
  uint uVar1;
  __cxa_eh_globals *p_Var2;
  
  p_Var2 = __cxa_get_globals_fast();
  if (p_Var2 == (__cxa_eh_globals *)0x0) {
    uVar1 = 0;
  }
  else {
    uVar1 = p_Var2->uncaughtExceptions;
  }
  return uVar1;
}


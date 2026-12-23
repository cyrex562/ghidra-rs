
void __cdecl std::terminate(void)

{
  __cxa_exception *p_Var1;
  bool bVar2;
  __cxa_eh_globals *p_Var3;
  
  p_Var3 = __cxa_get_globals_fast();
  if ((p_Var3 != (__cxa_eh_globals *)0x0) &&
     (p_Var1 = p_Var3->caughtExceptions, p_Var1 != (__cxa_exception *)0x0)) {
    bVar2 = __cxxabiv1::__isOurExceptionClass(&p_Var1->unwindHeader);
    if (bVar2) {
                    /* WARNING: Subroutine does not return */
      __terminate(p_Var1->terminateHandler);
    }
  }
                    /* WARNING: Subroutine does not return */
  __terminate(__cxa_terminate_handler);
}


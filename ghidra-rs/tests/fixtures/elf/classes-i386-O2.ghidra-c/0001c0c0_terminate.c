
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void std::terminate(void)

{
  __cxa_exception *p_Var1;
  bool bVar2;
  __cxa_eh_globals *p_Var3;
  
                    /* Unresolved local var: __cxa_eh_globals * globals@[???] */
                    /* try { // try from 0001c0cf to 0001c0f8 has its CatchHandler @ 0001c108 */
  p_Var3 = __cxa_get_globals_fast();
                    /* Unresolved local var: __cxa_exception * exception_header@[???] */
  if ((p_Var3 != (__cxa_eh_globals *)0x0) &&
     (p_Var1 = p_Var3->caughtExceptions, p_Var1 != (__cxa_exception *)0x0)) {
                    /* Unresolved local var: _Unwind_Exception * unwind_exception@[???] */
    bVar2 = __cxxabiv1::__isOurExceptionClass(&p_Var1->unwindHeader);
    if (bVar2) {
                    /* WARNING: Subroutine does not return */
      __terminate(p_Var1->terminateHandler);
    }
  }
                    /* WARNING: Subroutine does not return */
  __terminate(__cxa_terminate_handler);
}


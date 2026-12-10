
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void std::terminate(void)

{
  bool bVar1;
  __cxa_eh_globals *p_Var2;
  __cxa_exception *p_Var3;
  
                    /* Unresolved local var: __cxa_eh_globals * globals@[???] */
                    /* try { // try from 0101b278 to 0101b29f has its CatchHandler @ 0101b2ac */
  p_Var2 = __cxa_get_globals_fast();
                    /* Unresolved local var: __cxa_exception * exception_header@[???] */
                    /* Unresolved local var: _Unwind_Exception * unwind_exception@[???] */
  if (((p_Var2 != (__cxa_eh_globals *)0x0) &&
      (p_Var3 = p_Var2->caughtExceptions, p_Var3 != (__cxa_exception *)0x0)) &&
     (bVar1 = __cxxabiv1::__isOurExceptionClass(&p_Var3->unwindHeader), bVar1)) {
                    /* WARNING: Subroutine does not return */
    __terminate(p_Var3->terminateHandler);
  }
                    /* WARNING: Subroutine does not return */
  __terminate(__cxa_terminate_handler);
}


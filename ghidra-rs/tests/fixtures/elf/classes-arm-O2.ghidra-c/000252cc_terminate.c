
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void std::terminate(void)

{
  bool bVar1;
  __cxa_eh_globals *p_Var2;
  __cxa_exception *unaff_r4;
  
                    /* Unresolved local var: __cxa_eh_globals * globals@[???] */
  p_Var2 = __cxa_get_globals_fast();
                    /* Unresolved local var: __cxa_exception * exception_header@[???] */
  if (p_Var2 != (__cxa_eh_globals *)0x0) {
    unaff_r4 = p_Var2->caughtExceptions;
  }
                    /* Unresolved local var: _Unwind_Control_Block * unwind_exception@[???] */
  if ((p_Var2 != (__cxa_eh_globals *)0x0 && unaff_r4 != (__cxa_exception *)0x0) &&
     (bVar1 = __cxxabiv1::__isOurExceptionClass(&unaff_r4->unwindHeader), bVar1)) {
                    /* WARNING: Subroutine does not return */
    __terminate(unaff_r4->terminateHandler);
  }
  DataMemoryBarrier(0xb);
                    /* WARNING: Subroutine does not return */
  __terminate(__cxa_terminate_handler);
}



void __cdecl __cxa_rethrow(void)

{
  __cxa_exception *p_Var1;
  ulonglong uVar2;
  __cxa_eh_globals *p_Var3;
  int iVar4;
  ulonglong uVar5;
  
  p_Var3 = __cxa_get_globals();
  p_Var1 = p_Var3->caughtExceptions;
  if (p_Var1 != (__cxa_exception *)0x0) {
    uVar5 = (p_Var1->unwindHeader).exception_class & 0xffffffffffffff00;
    if (uVar5 == 0x434c4e47432b2b00) {
      p_Var1->handlerCount = -p_Var1->handlerCount;
      p_Var3->uncaughtExceptions = p_Var3->uncaughtExceptions + 1;
    }
    else {
      p_Var3->caughtExceptions = (__cxa_exception *)0x0;
    }
    _Unwind_RaiseException(&p_Var1->unwindHeader);
    uVar2 = (p_Var1->unwindHeader).exception_class;
    p_Var3 = __cxa_get_globals();
    if ((uVar2 & 0xffffffffffffff00) == 0x434c4e47432b2b00) {
      iVar4 = -p_Var1->handlerCount;
      if (iVar4 < 0) {
        iVar4 = p_Var1->handlerCount;
      }
      p_Var1->handlerCount = iVar4 + 1;
      if (p_Var1 != p_Var3->caughtExceptions) {
        p_Var1->nextException = p_Var3->caughtExceptions;
        p_Var3->caughtExceptions = p_Var1;
      }
      p_Var3->uncaughtExceptions = p_Var3->uncaughtExceptions - 1;
    }
    else {
      if (p_Var3->caughtExceptions != (__cxa_exception *)0x0) goto LAB_1400053cc;
      p_Var3->caughtExceptions = p_Var1;
    }
    if (uVar5 == 0x434c4e47432b2b00) {
                    /* WARNING: Subroutine does not return */
      std::__terminate(p_Var1->terminateHandler);
    }
  }
LAB_1400053cc:
                    /* WARNING: Subroutine does not return */
  std::terminate();
}


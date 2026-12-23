
void * __cdecl __cxa_begin_catch(void *param_1)

{
  __cxa_exception *p_Var1;
  ulonglong uVar2;
  __cxa_eh_globals *p_Var3;
  void *pvVar4;
  int iVar5;
  
  uVar2 = *(ulonglong *)param_1;
  p_Var3 = __cxa_get_globals();
  p_Var1 = (__cxa_exception *)((longlong)param_1 + -0x60);
  if (uVar2 >> 8 == 0x434c4e47432b2b) {
    iVar5 = -*(int *)((longlong)param_1 + -0x28);
    if (iVar5 < 0) {
      iVar5 = *(int *)((longlong)param_1 + -0x28);
    }
    *(int *)((longlong)param_1 + -0x28) = iVar5 + 1;
    if (p_Var1 != p_Var3->caughtExceptions) {
      *(__cxa_exception **)((longlong)param_1 + -0x30) = p_Var3->caughtExceptions;
      p_Var3->caughtExceptions = p_Var1;
    }
    p_Var3->uncaughtExceptions = p_Var3->uncaughtExceptions - 1;
    pvVar4 = *(void **)((longlong)param_1 + -8);
  }
  else {
    if (p_Var3->caughtExceptions != (__cxa_exception *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    p_Var3->caughtExceptions = p_Var1;
    pvVar4 = (void *)((longlong)param_1 + 0x40);
  }
  return pvVar4;
}


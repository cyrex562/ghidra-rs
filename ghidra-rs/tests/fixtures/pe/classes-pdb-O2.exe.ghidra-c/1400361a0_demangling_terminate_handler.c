
void __cdecl demangling_terminate_handler(void)

{
  __cxa_exception *p_Var1;
  type_info *ptVar2;
  bool bVar3;
  __cxa_eh_globals *p_Var4;
  ulong64 uVar5;
  __cxa_exception *local_28;
  
  p_Var4 = __cxa_get_globals_fast();
  if ((p_Var4 == (__cxa_eh_globals *)0x0) ||
     (p_Var1 = p_Var4->caughtExceptions, p_Var1 == (__cxa_exception *)0x0)) {
                    /* WARNING: Subroutine does not return */
    __abort_message("terminating");
  }
  bVar3 = __cxxabiv1::__isOurExceptionClass(&p_Var1->unwindHeader);
  if (!bVar3) {
                    /* WARNING: Subroutine does not return */
    __abort_message("terminating due to %s foreign exception");
  }
  uVar5 = __cxxabiv1::__getExceptionClass(&p_Var1->unwindHeader);
  if (uVar5 == 0x434c4e47432b2b01) {
    local_28 = (__cxa_exception *)p_Var1->referenceCount;
  }
  else {
    local_28 = p_Var1 + 1;
  }
  ptVar2 = p_Var1->exceptionType;
  __cxa_demangle(ptVar2->__type_name,(char *)0x0,(ulong64 *)0x0,(int *)0x0);
  bVar3 = __cxxabiv1::__class_type_info::can_catch
                    ((__class_type_info *)&_ZTISt9exception,(__shim_type_info *)ptVar2,&local_28);
  if (bVar3) {
    (**(code **)((longlong)local_28->reserve + 0x10))();
                    /* WARNING: Subroutine does not return */
    __abort_message("terminating due to %s exception of type %s: %s");
  }
                    /* WARNING: Subroutine does not return */
  __abort_message("terminating due to %s exception of type %s");
}


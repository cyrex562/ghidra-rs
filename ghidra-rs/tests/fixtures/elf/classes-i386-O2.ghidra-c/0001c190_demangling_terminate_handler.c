
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void demangling_terminate_handler(void)

{
  __cxa_exception *p_Var1;
  type_info *thrown_type;
  bool bVar2;
  __cxa_eh_globals *p_Var3;
  char *pcVar4;
  undefined4 uVar5;
  char *pcVar6;
  uint64_t uVar7;
  void *thrown_object;
  
                    /* Unresolved local var: __cxa_eh_globals * globals@[???]
                       Unresolved local var: __cxa_exception * exception_header@[???]
                       Unresolved local var: _Unwind_Exception * unwind_exception@[???]
                       Unresolved local var: __shim_type_info * thrown_type@[???]
                       Unresolved local var: char * name@[???]
                       Unresolved local var: __shim_type_info * catch_type@[???] */
  p_Var3 = __cxa_get_globals_fast();
  if ((p_Var3 == (__cxa_eh_globals *)0x0) ||
     (p_Var1 = p_Var3->caughtExceptions, p_Var1 == (__cxa_exception *)0x0)) {
                    /* WARNING: Subroutine does not return */
    __abort_message("terminating");
  }
  bVar2 = __cxxabiv1::__isOurExceptionClass(&p_Var1->unwindHeader);
  if (bVar2) {
    uVar7 = __cxxabiv1::__getExceptionClass(&p_Var1->unwindHeader);
    if (uVar7 == 0x434c4e47432b2b01) {
      thrown_object = (void *)p_Var1->referenceCount;
    }
    else {
      thrown_object = p_Var1 + 1;
    }
    thrown_type = p_Var1->exceptionType;
    pcVar6 = thrown_type->__type_name;
                    /* Unresolved local var: char * result@[???] */
    pcVar4 = __cxa_demangle(pcVar6,(char *)0x0,(size_t *)0x0,(intptr_t *)0x0);
    if (pcVar4 == (char *)0x0) {
      pcVar4 = pcVar6;
    }
    bVar2 = __cxxabiv1::__class_type_info::can_catch
                      ((__class_type_info *)&std::exception::typeinfo,
                       (__shim_type_info *)thrown_type,&thrown_object);
    pcVar6 = cause;
    if (bVar2) {
                    /* Unresolved local var: exception * e@[???] */
      uVar5 = (**(code **)(*(int *)thrown_object + 8))(thrown_object);
                    /* WARNING: Subroutine does not return */
      __abort_message("terminating due to %s exception of type %s: %s",pcVar6,pcVar4,uVar5);
    }
    pcVar6 = "terminating due to %s exception of type %s";
  }
  else {
    pcVar6 = "terminating due to %s foreign exception";
  }
                    /* WARNING: Subroutine does not return */
  __abort_message(pcVar6,cause);
}


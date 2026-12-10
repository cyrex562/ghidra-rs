
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void demangling_terminate_handler(void)

{
  bool bVar1;
  __cxa_eh_globals *p_Var2;
  uint64_t uVar3;
  char *pcVar4;
  undefined8 uVar5;
  __cxa_exception *p_Var6;
  char *MangledName;
  type_info *thrown_type;
  __cxa_exception *local_28;
  
                    /* Unresolved local var: void * thrown_object@[DW_OP_breg31(sp): +8]
                       Unresolved local var: __cxa_eh_globals * globals@[???]
                       Unresolved local var: __cxa_exception * exception_header@[???]
                       Unresolved local var: __shim_type_info * thrown_type@[???]
                       Unresolved local var: __shim_type_info * catch_type@[???]
                       Unresolved local var: char * name@[???]
                       Unresolved local var: _Unwind_Exception * unwind_exception@[???] */
  p_Var2 = __cxa_get_globals_fast();
  if ((p_Var2 == (__cxa_eh_globals *)0x0) ||
     (p_Var6 = p_Var2->caughtExceptions, p_Var6 == (__cxa_exception *)0x0)) {
                    /* WARNING: Subroutine does not return */
    __abort_message("terminating");
  }
  bVar1 = __cxxabiv1::__isOurExceptionClass(&p_Var6->unwindHeader);
  if (!bVar1) {
                    /* WARNING: Subroutine does not return */
    __abort_message("terminating due to %s foreign exception",cause);
  }
  uVar3 = __cxxabiv1::__getExceptionClass(&p_Var6->unwindHeader);
  if (uVar3 == 0x434c4e47432b2b01) {
    local_28 = (__cxa_exception *)p_Var6->referenceCount;
  }
  else {
    local_28 = p_Var6 + 1;
  }
  thrown_type = p_Var6->exceptionType;
  MangledName = thrown_type->__type_name;
  pcVar4 = __cxa_demangle(MangledName,(char *)0x0,(size_t *)0x0,(int *)0x0);
  if (pcVar4 != (char *)0x0) {
    MangledName = pcVar4;
  }
  bVar1 = __cxxabiv1::__class_type_info::can_catch
                    ((__class_type_info *)&std::exception::typeinfo,(__shim_type_info *)thrown_type,
                     &local_28);
  pcVar4 = cause;
  if (bVar1) {
                    /* Unresolved local var: exception * e@[???] */
    uVar5 = (**(code **)((long)local_28->reserve + 0x10))();
                    /* WARNING: Subroutine does not return */
    __abort_message("terminating due to %s exception of type %s: %s",pcVar4,MangledName,uVar5);
  }
                    /* WARNING: Subroutine does not return */
  __abort_message("terminating due to %s exception of type %s",cause,MangledName);
}


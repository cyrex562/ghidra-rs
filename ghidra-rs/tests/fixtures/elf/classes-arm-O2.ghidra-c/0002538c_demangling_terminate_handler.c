
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void demangling_terminate_handler(void)

{
  char *pcVar1;
  bool bVar2;
  __cxa_eh_globals *p_Var3;
  char *pcVar4;
  undefined4 uVar5;
  __cxa_exception *unaff_r5;
  type_info *thrown_type;
  char *MangledName;
  uint64_t uVar6;
  __cxa_exception *local_1c;
  
                    /* Unresolved local var: void * thrown_object@[DW_OP_breg13(sp): +4]
                       Unresolved local var: __cxa_eh_globals * globals@[???]
                       Unresolved local var: __cxa_exception * exception_header@[???]
                       Unresolved local var: _Unwind_Control_Block * unwind_exception@[???]
                       Unresolved local var: __shim_type_info * thrown_type@[???]
                       Unresolved local var: __shim_type_info * catch_type@[???]
                       Unresolved local var: char * name@[???] */
  p_Var3 = __cxa_get_globals_fast();
  if (p_Var3 != (__cxa_eh_globals *)0x0) {
    unaff_r5 = p_Var3->caughtExceptions;
  }
  if (p_Var3 == (__cxa_eh_globals *)0x0 || unaff_r5 == (__cxa_exception *)0x0) {
                    /* WARNING: Subroutine does not return */
    __abort_message("terminating");
  }
  bVar2 = __cxxabiv1::__isOurExceptionClass(&unaff_r5->unwindHeader);
  if (!bVar2) {
                    /* WARNING: Subroutine does not return */
    __abort_message("terminating due to %s foreign exception",cause);
  }
  uVar6 = __cxxabiv1::__getExceptionClass(&unaff_r5->unwindHeader);
  if (uVar6 == 0x434c4e47432b2b01) {
    local_1c = (__cxa_exception *)unaff_r5->referenceCount;
  }
  else {
    local_1c = unaff_r5 + 1;
  }
  thrown_type = unaff_r5->exceptionType;
  MangledName = thrown_type->__type_name;
  pcVar4 = __cxa_demangle(MangledName,(char *)0x0,(size_t *)0x0,(intptr_t *)0x0);
  bVar2 = __cxxabiv1::__class_type_info::can_catch
                    ((__class_type_info *)&std::exception::typeinfo,(__shim_type_info *)thrown_type,
                     &local_1c);
  pcVar1 = cause;
  if (pcVar4 == (char *)0x0) {
    pcVar4 = MangledName;
  }
  if (bVar2) {
                    /* Unresolved local var: exception * e@[???] */
    uVar5 = (**(code **)((int)local_1c->reserve + 8))();
                    /* WARNING: Subroutine does not return */
    __abort_message("terminating due to %s exception of type %s: %s",pcVar1,pcVar4,uVar5);
  }
                    /* WARNING: Subroutine does not return */
  __abort_message("terminating due to %s exception of type %s",cause,pcVar4);
}


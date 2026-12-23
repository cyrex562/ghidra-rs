
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* demangling_terminate_handler() */

void demangling_terminate_handler(void)

{
  long lVar1;
  __shim_type_info *p_Var2;
  undefined *puVar3;
  char cVar4;
  long *plVar5;
  long lVar6;
  undefined8 uVar7;
  long *local_28;
  
  plVar5 = (long *)___cxa_get_globals_fast();
  if ((plVar5 == (long *)0x0) || (lVar1 = *plVar5, lVar1 == 0)) {
                    /* WARNING: Subroutine does not return */
    ___abort_message("terminating");
  }
  cVar4 = __cxxabiv1::__isOurExceptionClass((_Unwind_Exception *)(lVar1 + 0x60));
  if (cVar4 == '\0') {
                    /* WARNING: Subroutine does not return */
    ___abort_message("terminating due to %s foreign exception",cause);
  }
  lVar6 = __cxxabiv1::__getExceptionClass((_Unwind_Exception *)(lVar1 + 0x60));
  if (lVar6 == 0x434c4e47432b2b01) {
    local_28 = *(long **)(lVar1 + 8);
  }
  else {
    local_28 = (long *)(lVar1 + 0x80);
  }
  p_Var2 = *(__shim_type_info **)(lVar1 + 0x10);
  lVar1 = *(long *)(p_Var2 + 8);
  lVar6 = ___cxa_demangle(lVar1,0,0,0);
  if (lVar6 == 0) {
    lVar6 = lVar1;
  }
  cVar4 = __cxxabiv1::__class_type_info::can_catch
                    ((__class_type_info *)&std::exception::typeinfo,p_Var2,&local_28);
  puVar3 = cause;
  if (cVar4 == '\0') {
                    /* WARNING: Subroutine does not return */
    ___abort_message("terminating due to %s exception of type %s",cause,lVar6);
  }
  uVar7 = (**(code **)(*local_28 + 0x10))();
                    /* WARNING: Subroutine does not return */
  ___abort_message("terminating due to %s exception of type %s: %s",puVar3,lVar6,uVar7);
}


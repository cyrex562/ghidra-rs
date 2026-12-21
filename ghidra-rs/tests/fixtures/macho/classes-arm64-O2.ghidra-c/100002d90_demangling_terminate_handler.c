
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* demangling_terminate_handler() */

void demangling_terminate_handler(void)

{
  int iVar1;
  long *plVar2;
  ulong uVar3;
  long lVar4;
  long lVar5;
  long *local_28;
  
  plVar2 = (long *)___cxa_get_globals_fast();
  if ((plVar2 == (long *)0x0) || (lVar5 = *plVar2, lVar5 == 0)) {
                    /* WARNING: Subroutine does not return */
    ___abort_message("terminating");
  }
  uVar3 = __cxxabiv1::__isOurExceptionClass((_Unwind_Exception *)(lVar5 + 0x60));
  if ((uVar3 & 1) == 0) {
                    /* WARNING: Subroutine does not return */
    ___abort_message("terminating due to %s foreign exception");
  }
  lVar4 = __cxxabiv1::__getExceptionClass((_Unwind_Exception *)(lVar5 + 0x60));
  if (lVar4 == 0x434c4e47432b2b01) {
    local_28 = *(long **)(lVar5 + 8);
  }
  else {
    local_28 = (long *)(lVar5 + 0x80);
  }
  lVar5 = *(long *)(lVar5 + 0x10);
  ___cxa_demangle(*(ulong *)(lVar5 + 8) & 0x7fffffffffffffff,0,0,0);
  iVar1 = (**(code **)(*(long *)PTR_typeinfo_100028068 + 0x20))
                    (PTR_typeinfo_100028068,lVar5,&local_28);
  if (iVar1 == 0) {
                    /* WARNING: Subroutine does not return */
    ___abort_message("terminating due to %s exception of type %s");
  }
  (**(code **)(*local_28 + 0x10))();
                    /* WARNING: Subroutine does not return */
  ___abort_message("terminating due to %s exception of type %s: %s");
}


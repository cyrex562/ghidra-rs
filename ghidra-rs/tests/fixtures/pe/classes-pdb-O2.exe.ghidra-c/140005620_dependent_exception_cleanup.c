
void __cdecl dependent_exception_cleanup(<unnamed_tag_000014E0> param_1,_Unwind_Exception *param_2)

{
  longlong *plVar1;
  ulong64 uVar2;
  
  if (param_1 != _URC_FOREIGN_EXCEPTION_CAUGHT) {
                    /* WARNING: Subroutine does not return */
    std::__terminate((_func___cdecl_void *)param_2[-1].exception_cleanup);
  }
  uVar2 = param_2[-2].private_[3];
  if (uVar2 != 0) {
    LOCK();
    plVar1 = (longlong *)(uVar2 - 0x98);
    *plVar1 = *plVar1 + -1;
    UNLOCK();
    if (*plVar1 == 0) {
      if (*(code **)(uVar2 - 0x88) != (code *)0x0) {
        (**(code **)(uVar2 - 0x88))(uVar2);
      }
      __cxxabiv1::__aligned_free_with_fallback((void *)(uVar2 - 0xa0));
    }
  }
  __cxxabiv1::__aligned_free_with_fallback(param_2[-2].private_ + 2);
  return;
}


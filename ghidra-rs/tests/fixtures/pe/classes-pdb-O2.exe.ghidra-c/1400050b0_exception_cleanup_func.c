
void __cdecl
__cxxabiv1::exception_cleanup_func(<unnamed_tag_000014E0> param_1,_Unwind_Exception *param_2)

{
  ulong64 *puVar1;
  
  if (param_1 != _URC_FOREIGN_EXCEPTION_CAUGHT) {
                    /* WARNING: Subroutine does not return */
    std::__terminate((_func___cdecl_void *)param_2[-1].exception_cleanup);
  }
  LOCK();
  puVar1 = param_2[-2].private_ + 3;
  *puVar1 = *puVar1 - 1;
  UNLOCK();
  if (*puVar1 == 0) {
    if ((code *)param_2[-2].private_[5] != (code *)0x0) {
      (*(code *)param_2[-2].private_[5])(param_2 + 1);
    }
    __aligned_free_with_fallback(param_2[-2].private_ + 2);
  }
  return;
}


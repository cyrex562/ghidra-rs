
void __cdecl __cxa_decrement_exception_refcount(void *param_1)

{
  longlong *plVar1;
  
  if (param_1 != (void *)0x0) {
    LOCK();
    plVar1 = (longlong *)((longlong)param_1 + -0x98);
    *plVar1 = *plVar1 + -1;
    UNLOCK();
    if (*plVar1 == 0) {
      if (*(code **)((longlong)param_1 + -0x88) != (code *)0x0) {
        (**(code **)((longlong)param_1 + -0x88))();
      }
      __cxxabiv1::__aligned_free_with_fallback((void *)((longlong)param_1 + -0xa0));
    }
  }
  return;
}


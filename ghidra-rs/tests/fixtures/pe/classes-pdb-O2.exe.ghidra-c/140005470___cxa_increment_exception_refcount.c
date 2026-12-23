
void __cdecl __cxa_increment_exception_refcount(void *param_1)

{
  if (param_1 != (void *)0x0) {
    LOCK();
    *(longlong *)((longlong)param_1 + -0x98) = *(longlong *)((longlong)param_1 + -0x98) + 1;
    UNLOCK();
  }
  return;
}


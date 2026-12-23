
void __cdecl __cxxabiv1::__aligned_free_with_fallback(void *param_1)

{
  if (param_1 < &::`anonymous_namespace'::freelist && (void *)0x14006f24f < param_1) {
    ::`anonymous_namespace'::fallback_free(param_1);
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400365bc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  _aligned_free(param_1);
  return;
}


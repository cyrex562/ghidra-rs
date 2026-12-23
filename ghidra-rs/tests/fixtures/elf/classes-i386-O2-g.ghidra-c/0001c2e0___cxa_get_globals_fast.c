
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

__cxa_eh_globals * __cxa_get_globals_fast(void)

{
  int *in_GS_OFFSET;
  
  return (__cxa_eh_globals *)(*in_GS_OFFSET + -8);
}


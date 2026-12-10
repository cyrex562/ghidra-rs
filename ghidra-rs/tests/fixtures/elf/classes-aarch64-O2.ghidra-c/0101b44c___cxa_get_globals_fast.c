
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

__cxa_eh_globals * __cxa_get_globals_fast(void)

{
  long lVar1;
  
  lVar1 = tpidr_el0;
  return (__cxa_eh_globals *)(lVar1 + 0x10);
}


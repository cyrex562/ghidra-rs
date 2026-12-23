
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

__cxa_eh_globals * __cxa_get_globals_fast(void)

{
  __cxa_eh_globals *p_Var1;
  
  p_Var1 = (__cxa_eh_globals *)__tls_get_addr(&PTR_00055c8c);
  return p_Var1;
}


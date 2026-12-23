
void __cdecl __do_global_dtors(void)

{
  _func___cdecl_void *p_Var1;
  
  p_Var1 = *p;
  while (p_Var1 != (_func___cdecl_void *)0x0) {
    (*p_Var1)();
    p_Var1 = p[1];
    p = p + 1;
  }
  return;
}


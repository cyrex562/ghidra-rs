
void __cdecl __dyn_tls_dtor(void *param_1,ulong param_2,void *param_3)

{
  if ((param_2 == 3) || (param_2 == 0)) {
    __mingw_TLScallback(param_1,param_2,param_3);
    return;
  }
  return;
}


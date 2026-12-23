
/* WARNING: Removing unreachable block (ram,0x0001400021d9) */
/* WARNING: Removing unreachable block (ram,0x0001400021e1) */
/* WARNING: Removing unreachable block (ram,0x0001400021d0) */

void __cdecl __dyn_tls_init(void *param_1,ulong param_2,void *param_3)

{
  if (_CRT_MT != 2) {
    _CRT_MT = 2;
  }
  if (param_2 == 1) {
    __mingw_TLScallback(param_1,1,param_3);
    return;
  }
  return;
}



/* WARNING: Removing unreachable block (ram,0x00402180) */
/* WARNING: Removing unreachable block (ram,0x00402197) */
/* WARNING: Removing unreachable block (ram,0x0040219d) */
/* WARNING: Removing unreachable block (ram,0x00402190) */

void __cdecl __dyn_tls_init(void *param_1,ulong param_2,void *param_3)

{
  if (_CRT_MT != 2) {
    _CRT_MT = 2;
  }
  if (param_2 == 1) {
    __mingw_TLScallback(param_1,1,param_3);
  }
  return;
}


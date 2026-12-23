
/* WARNING: Removing unreachable block (ram,0x000140001ffc) */
/* WARNING: Removing unreachable block (ram,0x000140002014) */
/* WARNING: Removing unreachable block (ram,0x00014000201c) */
/* WARNING: Removing unreachable block (ram,0x000140002008) */

void __dyn_tls_init(void *param_1,ulong param_2,void *param_3)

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


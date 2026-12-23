
/* WARNING: Removing unreachable block (ram,0x10001cb6) */
/* WARNING: Removing unreachable block (ram,0x10001cbc) */
/* WARNING: Removing unreachable block (ram,0x10001cbe) */

undefined4 * tls_callback_0(undefined4 *param_1,int param_2)

{
  if (DAT_10036074 != 2) {
    DAT_10036074 = 2;
  }
  if (param_2 == 1) {
    if (DAT_100360ac == 0) {
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_10036094);
    }
    DAT_100360ac = 1;
    return (undefined4 *)0x1;
  }
  if (param_2 == 2) {
    param_1 = &DAT_10032900;
  }
  return param_1;
}


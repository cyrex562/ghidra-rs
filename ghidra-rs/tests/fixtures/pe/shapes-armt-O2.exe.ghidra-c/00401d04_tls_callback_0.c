
/* WARNING: Removing unreachable block (ram,0x00401d3e) */
/* WARNING: Removing unreachable block (ram,0x00401d44) */
/* WARNING: Removing unreachable block (ram,0x00401d46) */

undefined4 * tls_callback_0(undefined4 *param_1,int param_2)

{
  if (DAT_00437080 != 2) {
    DAT_00437080 = 2;
  }
  if (param_2 == 1) {
    if (DAT_004370c0 == 0) {
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_004370a8);
    }
    DAT_004370c0 = 1;
    return (undefined4 *)0x1;
  }
  if (param_2 == 2) {
    param_1 = &DAT_00433a50;
  }
  return param_1;
}


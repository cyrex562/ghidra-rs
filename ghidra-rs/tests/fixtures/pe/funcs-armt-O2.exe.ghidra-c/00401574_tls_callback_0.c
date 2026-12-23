
/* WARNING: Removing unreachable block (ram,0x004015ae) */
/* WARNING: Removing unreachable block (ram,0x004015b4) */
/* WARNING: Removing unreachable block (ram,0x004015b6) */

undefined * tls_callback_0(undefined *param_1,int param_2)

{
  if (DAT_00436024 != 2) {
    DAT_00436024 = 2;
  }
  if (param_2 == 1) {
    if (DAT_00436068 == 0) {
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_00436050);
    }
    DAT_00436068 = 1;
    return (undefined *)0x1;
  }
  if (param_2 == 2) {
    param_1 = &DAT_004329c8;
  }
  return param_1;
}



/* WARNING: Removing unreachable block (ram,0x0043f938) */
/* WARNING: Removing unreachable block (ram,0x0043f9ac) */
/* WARNING: Removing unreachable block (ram,0x0043f9c8) */

undefined8
__atomic_compare_exchange_16(longlong *param_1,longlong *param_2,longlong param_3,longlong param_4)

{
  char cVar1;
  char *pcVar2;
  longlong lVar3;
  
  pcVar2 = _Lcompiler_rt_atomics_spinlocks + ((ulonglong)param_1 & 0x1f0) * 8;
  do {
    cVar1 = *pcVar2;
    *pcVar2 = -1;
  } while (cVar1 != '\0');
  lVar3 = param_1[1];
  if (lVar3 == param_2[1] && *param_1 == *param_2) {
    *param_1 = param_3;
    param_1[1] = param_4;
    *pcVar2 = '\0';
    return 1;
  }
  *param_2 = *param_1;
  param_2[1] = lVar3;
  *pcVar2 = '\0';
  return 0;
}


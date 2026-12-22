
/* WARNING: Removing unreachable block (ram,0x0043fd40) */
/* WARNING: Removing unreachable block (ram,0x0043fd88) */

undefined8 *
__atomic_store_16(undefined8 *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  char cVar1;
  char *pcVar2;
  
  pcVar2 = _Lcompiler_rt_atomics_spinlocks + ((ulonglong)param_1 & 0x1f0) * 8;
  do {
    cVar1 = *pcVar2;
    *pcVar2 = -1;
  } while (cVar1 != '\0');
  *param_1 = param_3;
  param_1[1] = param_4;
  *pcVar2 = '\0';
  return param_1;
}


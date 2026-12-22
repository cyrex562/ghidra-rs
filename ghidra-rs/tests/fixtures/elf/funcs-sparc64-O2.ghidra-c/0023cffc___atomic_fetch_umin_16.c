
/* WARNING: Removing unreachable block (ram,0x0023cffc) */
/* WARNING: Removing unreachable block (ram,0x0023d078) */

ulonglong __atomic_fetch_umin_16
                    (ulonglong *param_1,undefined8 param_2,ulonglong param_3,ulonglong param_4)

{
  char cVar1;
  ulonglong uVar2;
  char *pcVar3;
  bool bVar4;
  
  pcVar3 = _Lcompiler_rt_atomics_spinlocks + ((ulonglong)param_1 & 0x1f0) * 8;
  do {
    cVar1 = *pcVar3;
    *pcVar3 = -1;
  } while (cVar1 != '\0');
  uVar2 = *param_1;
  bVar4 = param_3 <= uVar2;
  if (uVar2 == param_3) {
    bVar4 = param_4 <= param_1[1];
  }
  if (!bVar4) {
    param_3 = uVar2;
    param_4 = param_1[1];
  }
  *param_1 = param_3;
  param_1[1] = param_4;
  *pcVar3 = '\0';
  return uVar2;
}


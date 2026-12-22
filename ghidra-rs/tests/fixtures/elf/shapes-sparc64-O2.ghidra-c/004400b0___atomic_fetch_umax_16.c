
/* WARNING: Removing unreachable block (ram,0x004400b0) */
/* WARNING: Removing unreachable block (ram,0x0044012c) */

ulonglong __atomic_fetch_umax_16
                    (ulonglong *param_1,undefined8 param_2,ulonglong param_3,ulonglong param_4)

{
  bool bVar1;
  char cVar2;
  ulonglong uVar3;
  char *pcVar4;
  
  pcVar4 = _Lcompiler_rt_atomics_spinlocks + ((ulonglong)param_1 & 0x1f0) * 8;
  do {
    cVar2 = *pcVar4;
    *pcVar4 = -1;
  } while (cVar2 != '\0');
  uVar3 = *param_1;
  bVar1 = uVar3 <= param_3;
  if (uVar3 == param_3) {
    bVar1 = param_1[1] <= param_4;
  }
  if (!bVar1) {
    param_3 = uVar3;
    param_4 = param_1[1];
  }
  *param_1 = param_3;
  param_1[1] = param_4;
  *pcVar4 = '\0';
  return uVar3;
}


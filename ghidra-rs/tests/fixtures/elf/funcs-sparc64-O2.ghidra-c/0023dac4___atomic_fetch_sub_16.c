
/* WARNING: Removing unreachable block (ram,0x0023dac4) */
/* WARNING: Removing unreachable block (ram,0x0023db30) */

longlong __atomic_fetch_sub_16
                   (longlong *param_1,undefined8 param_2,longlong param_3,ulonglong param_4)

{
  char cVar1;
  ulonglong uVar2;
  longlong lVar3;
  char *pcVar4;
  
  pcVar4 = _Lcompiler_rt_atomics_spinlocks + ((ulonglong)param_1 & 0x1f0) * 8;
  do {
    cVar1 = *pcVar4;
    *pcVar4 = -1;
  } while (cVar1 != '\0');
  uVar2 = param_1[1];
  lVar3 = *param_1;
  param_1[1] = uVar2 - param_4;
  *param_1 = (lVar3 - param_3) - (ulonglong)(uVar2 < param_4);
  *pcVar4 = '\0';
  return lVar3;
}



/* WARNING: Removing unreachable block (ram,0x0023dc98) */
/* WARNING: Removing unreachable block (ram,0x0023dd04) */

longlong __atomic_fetch_add_16
                   (longlong *param_1,undefined8 param_2,longlong param_3,longlong param_4)

{
  char cVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  char *pcVar5;
  
  pcVar5 = _Lcompiler_rt_atomics_spinlocks + ((ulonglong)param_1 & 0x1f0) * 8;
  do {
    cVar1 = *pcVar5;
    *pcVar5 = -1;
  } while (cVar1 != '\0');
  lVar4 = *param_1;
  uVar2 = param_1[1];
  uVar3 = uVar2 + param_4;
  param_1[1] = uVar3;
  *param_1 = lVar4 + param_3 + (ulonglong)(uVar3 < uVar2);
  *pcVar5 = '\0';
  return lVar4;
}


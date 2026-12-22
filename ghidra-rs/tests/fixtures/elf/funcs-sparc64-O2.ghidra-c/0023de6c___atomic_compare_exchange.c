
/* WARNING: Removing unreachable block (ram,0x0023de6c) */
/* WARNING: Removing unreachable block (ram,0x0023df14) */
/* WARNING: Removing unreachable block (ram,0x0023df4c) */

undefined8 __atomic_compare_exchange(uint param_1,char *param_2,char *param_3,longlong param_4)

{
  ulonglong uVar1;
  char cVar2;
  char *pcVar3;
  ulonglong uVar4;
  char *pcVar5;
  char *pcVar6;
  
  pcVar5 = _Lcompiler_rt_atomics_spinlocks + ((ulonglong)param_2 & 0x1f8) * 8;
  do {
    cVar2 = *pcVar5;
    *pcVar5 = -1;
  } while (cVar2 != '\0');
  uVar1 = (ulonglong)param_1;
  if (param_1 != 0) {
    pcVar3 = param_3;
    uVar4 = uVar1;
    pcVar6 = param_2;
    do {
      if (*pcVar3 != *pcVar6) {
        if (uVar1 != 0) {
          uVar4 = 0;
          do {
            param_3[uVar4] = param_2[uVar4];
            uVar4 = uVar4 + 1;
          } while (uVar4 < uVar1);
        }
        *pcVar5 = '\0';
        return 0;
      }
      uVar4 = uVar4 - 1;
      pcVar3 = pcVar3 + 1;
      pcVar6 = pcVar6 + 1;
    } while (uVar4 != 0);
  }
  if (uVar1 != 0) {
    uVar4 = 0;
    do {
      param_2[uVar4] = *(char *)(param_4 + uVar4);
      uVar4 = uVar4 + 1;
    } while (uVar4 < uVar1);
  }
  *pcVar5 = '\0';
  return 1;
}



/* WARNING: Removing unreachable block (ram,0x00440df4) */
/* WARNING: Removing unreachable block (ram,0x00440e80) */

ulonglong __atomic_exchange(uint param_1,ulonglong param_2,longlong param_3,longlong param_4)

{
  ulonglong uVar1;
  char cVar2;
  char *pcVar3;
  ulonglong uVar4;
  
  pcVar3 = _Lcompiler_rt_atomics_spinlocks + (param_2 & 0x1f8) * 8;
  do {
    cVar2 = *pcVar3;
    *pcVar3 = -1;
  } while (cVar2 != '\0');
  uVar1 = (ulonglong)param_1;
  if (param_1 != 0) {
    uVar4 = 0;
    do {
      *(undefined1 *)(param_4 + uVar4) = *(undefined1 *)(param_2 + uVar4);
      uVar4 = uVar4 + 1;
    } while (uVar4 < uVar1);
  }
  if (uVar1 != 0) {
    uVar4 = 0;
    do {
      *(undefined1 *)(param_2 + uVar4) = *(undefined1 *)(param_3 + uVar4);
      uVar4 = uVar4 + 1;
    } while (uVar4 < uVar1);
  }
  *pcVar3 = '\0';
  return uVar1;
}


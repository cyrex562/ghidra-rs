
/* WARNING: Removing unreachable block (ram,0x0023dfe8) */
/* WARNING: Removing unreachable block (ram,0x0023e054) */

ulonglong __atomic_store(ulonglong param_1,ulonglong param_2,longlong param_3)

{
  char cVar1;
  char *pcVar2;
  ulonglong uVar3;
  
  pcVar2 = _Lcompiler_rt_atomics_spinlocks + (param_2 & 0x1f8) * 8;
  do {
    cVar1 = *pcVar2;
    *pcVar2 = -1;
  } while (cVar1 != '\0');
  if ((int)param_1 != 0) {
    uVar3 = 0;
    param_1 = param_1 & 0xffffffff;
    do {
      *(undefined1 *)(param_2 + uVar3) = *(undefined1 *)(param_3 + uVar3);
      uVar3 = uVar3 + 1;
    } while (uVar3 < param_1);
  }
  *pcVar2 = '\0';
  return param_1;
}


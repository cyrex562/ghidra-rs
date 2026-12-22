
/* WARNING: Removing unreachable block (ram,0x0043fdf0) */
/* WARNING: Removing unreachable block (ram,0x0043fe38) */

undefined8 __atomic_load_16(undefined8 *param_1)

{
  char cVar1;
  undefined8 uVar2;
  char *pcVar3;
  
  pcVar3 = _Lcompiler_rt_atomics_spinlocks + ((ulonglong)param_1 & 0x1f0) * 8;
  do {
    cVar1 = *pcVar3;
    *pcVar3 = -1;
  } while (cVar1 != '\0');
  uVar2 = *param_1;
  *pcVar3 = '\0';
  return uVar2;
}


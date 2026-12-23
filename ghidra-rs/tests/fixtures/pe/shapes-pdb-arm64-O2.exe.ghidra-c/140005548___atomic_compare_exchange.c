
int __atomic_compare_exchange
              (uint param_1,uchar *param_2,uchar *param_3,uchar *param_4,int param_5,int param_6)

{
  compiler_rt_atomics_SpinlockTable_Spinlock *pcVar1;
  char cVar2;
  bool bVar3;
  ulonglong uVar4;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar5;
  uchar *puVar6;
  ulonglong uVar7;
  uchar *puVar8;
  
  pcVar1 = spinlocks.list + ((ulonglong)param_2 >> 3 & 0x3f);
  do {
    cVar5 = pcVar1->v;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(pcVar1,0x10);
    if (bVar3) {
      pcVar1->v = Locked;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || cVar5 != Unlocked);
  uVar4 = (ulonglong)param_1;
  if (param_1 != 0) {
    puVar6 = param_2;
    puVar8 = param_3;
    uVar7 = uVar4;
    do {
      if (*puVar8 != *puVar6) {
        if (uVar4 != 0) {
          uVar7 = 0;
          do {
            param_3[uVar7] = param_2[uVar7];
            uVar7 = uVar7 + 1;
          } while (uVar7 < uVar4);
        }
        pcVar1->v = Unlocked;
        return 0;
      }
      uVar7 = uVar7 - 1;
      puVar6 = puVar6 + 1;
      puVar8 = puVar8 + 1;
    } while (uVar7 != 0);
  }
  if (uVar4 != 0) {
    uVar7 = 0;
    do {
      param_2[uVar7] = param_4[uVar7];
      uVar7 = uVar7 + 1;
    } while (uVar7 < uVar4);
  }
  pcVar1->v = Unlocked;
  return 1;
}


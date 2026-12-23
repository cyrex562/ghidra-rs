
void * _weak____chkstk_default(size_t _Size)

{
  compiler_rt_atomics_SpinlockTable_Spinlock *pcVar1;
  char cVar2;
  bool bVar3;
  ulonglong in_x1;
  longlong in_x2;
  ulonglong uVar4;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar5;
  
  pcVar1 = spinlocks.list + (in_x1 >> 3 & 0x3f);
  do {
    cVar5 = pcVar1->v;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(pcVar1,0x10);
    if (bVar3) {
      pcVar1->v = Locked;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || cVar5 != Unlocked);
  if ((int)_Size != 0) {
    uVar4 = 0;
    do {
      *(undefined1 *)(in_x2 + uVar4) = *(undefined1 *)(in_x1 + uVar4);
      uVar4 = uVar4 + 1;
    } while (uVar4 < (_Size & 0xffffffff));
  }
  pcVar1->v = Unlocked;
  return (void *)_Size;
}


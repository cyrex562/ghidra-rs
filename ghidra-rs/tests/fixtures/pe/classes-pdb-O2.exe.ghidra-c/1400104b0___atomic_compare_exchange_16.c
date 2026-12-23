
int __cdecl
__atomic_compare_exchange_16
          (ulong128 *param_1,ulong128 *param_2,ulong128 *param_3,int param_4,int param_5)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  undefined8 uVar3;
  ulong128 uVar4;
  undefined1 auVar5 [16];
  
  uVar4 = *param_3;
  uVar3 = *(undefined8 *)((longlong)param_3 + 8);
  pcVar1 = &spinlocks.list[0].v + ((uint)param_1 & 0x1f0);
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  auVar5[0] = -((char)*param_1 == (char)*param_2);
  auVar5[1] = -(*(char *)((longlong)param_1 + 1) == *(char *)((longlong)param_2 + 1));
  auVar5[2] = -(*(char *)((longlong)param_1 + 2) == *(char *)((longlong)param_2 + 2));
  auVar5[3] = -(*(char *)((longlong)param_1 + 3) == *(char *)((longlong)param_2 + 3));
  auVar5[4] = -(*(char *)((longlong)param_1 + 4) == *(char *)((longlong)param_2 + 4));
  auVar5[5] = -(*(char *)((longlong)param_1 + 5) == *(char *)((longlong)param_2 + 5));
  auVar5[6] = -(*(char *)((longlong)param_1 + 6) == *(char *)((longlong)param_2 + 6));
  auVar5[7] = -(*(char *)((longlong)param_1 + 7) == *(char *)((longlong)param_2 + 7));
  auVar5[8] = -(*(char *)((longlong)param_1 + 8) == *(char *)((longlong)param_2 + 8));
  auVar5[9] = -(*(char *)((longlong)param_1 + 9) == *(char *)((longlong)param_2 + 9));
  auVar5[10] = -(*(char *)((longlong)param_1 + 10) == *(char *)((longlong)param_2 + 10));
  auVar5[0xb] = -(*(char *)((longlong)param_1 + 0xb) == *(char *)((longlong)param_2 + 0xb));
  auVar5[0xc] = -(*(char *)((longlong)param_1 + 0xc) == *(char *)((longlong)param_2 + 0xc));
  auVar5[0xd] = -(*(char *)((longlong)param_1 + 0xd) == *(char *)((longlong)param_2 + 0xd));
  auVar5[0xe] = -(*(char *)((longlong)param_1 + 0xe) == *(char *)((longlong)param_2 + 0xe));
  auVar5[0xf] = -(*(char *)((longlong)param_1 + 0xf) == *(char *)((longlong)param_2 + 0xf));
  if ((ushort)((ushort)(SUB161(auVar5 >> 7,0) & 1) | (ushort)(SUB161(auVar5 >> 0xf,0) & 1) << 1 |
               (ushort)(SUB161(auVar5 >> 0x17,0) & 1) << 2 |
               (ushort)(SUB161(auVar5 >> 0x1f,0) & 1) << 3 |
               (ushort)(SUB161(auVar5 >> 0x27,0) & 1) << 4 |
               (ushort)(SUB161(auVar5 >> 0x2f,0) & 1) << 5 |
               (ushort)(SUB161(auVar5 >> 0x37,0) & 1) << 6 |
               (ushort)(SUB161(auVar5 >> 0x3f,0) & 1) << 7 |
               (ushort)(SUB161(auVar5 >> 0x47,0) & 1) << 8 |
               (ushort)(SUB161(auVar5 >> 0x4f,0) & 1) << 9 |
               (ushort)(SUB161(auVar5 >> 0x57,0) & 1) << 10 |
               (ushort)(SUB161(auVar5 >> 0x5f,0) & 1) << 0xb |
               (ushort)(SUB161(auVar5 >> 0x67,0) & 1) << 0xc |
               (ushort)(SUB161(auVar5 >> 0x6f,0) & 1) << 0xd |
               (ushort)(SUB161(auVar5 >> 0x77,0) & 1) << 0xe | (ushort)(auVar5[0xf] >> 7) << 0xf) ==
      0xffff) {
    *(longlong *)param_1 = (longlong)uVar4;
    *(undefined8 *)((longlong)param_1 + 8) = uVar3;
    *pcVar1 = Unlocked;
    return 1;
  }
  uVar3 = *(undefined8 *)((longlong)param_1 + 8);
  *(longlong *)param_2 = (longlong)*param_1;
  *(undefined8 *)((longlong)param_2 + 8) = uVar3;
  *pcVar1 = Unlocked;
  return 0;
}


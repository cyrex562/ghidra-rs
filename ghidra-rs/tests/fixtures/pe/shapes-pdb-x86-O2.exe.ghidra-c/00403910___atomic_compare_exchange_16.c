
int __cdecl
__atomic_compare_exchange_16
          (ulong128 *param_1,ulong128 *param_2,ulong128 param_3,int param_4,int param_5)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  ulong128 uVar5;
  bool bVar6;
  undefined1 auVar7 [16];
  
  pcVar1 = &spinlocks.list[0].v + ((uint)param_1 & 0x1f8) * 2;
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  auVar7[0] = -((char)*param_2 == (char)*param_1);
  auVar7[1] = -(*(char *)((int)param_2 + 1) == *(char *)((int)param_1 + 1));
  auVar7[2] = -(*(char *)((int)param_2 + 2) == *(char *)((int)param_1 + 2));
  auVar7[3] = -(*(char *)((int)param_2 + 3) == *(char *)((int)param_1 + 3));
  auVar7[4] = -(*(char *)((int)param_2 + 4) == *(char *)((int)param_1 + 4));
  auVar7[5] = -(*(char *)((int)param_2 + 5) == *(char *)((int)param_1 + 5));
  auVar7[6] = -(*(char *)((int)param_2 + 6) == *(char *)((int)param_1 + 6));
  auVar7[7] = -(*(char *)((int)param_2 + 7) == *(char *)((int)param_1 + 7));
  auVar7[8] = -(*(char *)((int)param_2 + 8) == *(char *)((int)param_1 + 8));
  auVar7[9] = -(*(char *)((int)param_2 + 9) == *(char *)((int)param_1 + 9));
  auVar7[10] = -(*(char *)((int)param_2 + 10) == *(char *)((int)param_1 + 10));
  auVar7[0xb] = -(*(char *)((int)param_2 + 0xb) == *(char *)((int)param_1 + 0xb));
  auVar7[0xc] = -(*(char *)((int)param_2 + 0xc) == *(char *)((int)param_1 + 0xc));
  auVar7[0xd] = -(*(char *)((int)param_2 + 0xd) == *(char *)((int)param_1 + 0xd));
  auVar7[0xe] = -(*(char *)((int)param_2 + 0xe) == *(char *)((int)param_1 + 0xe));
  auVar7[0xf] = -(*(char *)((int)param_2 + 0xf) == *(char *)((int)param_1 + 0xf));
  bVar6 = (ushort)((ushort)(SUB161(auVar7 >> 7,0) & 1) | (ushort)(SUB161(auVar7 >> 0xf,0) & 1) << 1
                   | (ushort)(SUB161(auVar7 >> 0x17,0) & 1) << 2 |
                   (ushort)(SUB161(auVar7 >> 0x1f,0) & 1) << 3 |
                   (ushort)(SUB161(auVar7 >> 0x27,0) & 1) << 4 |
                   (ushort)(SUB161(auVar7 >> 0x2f,0) & 1) << 5 |
                   (ushort)(SUB161(auVar7 >> 0x37,0) & 1) << 6 |
                   (ushort)(SUB161(auVar7 >> 0x3f,0) & 1) << 7 |
                   (ushort)(SUB161(auVar7 >> 0x47,0) & 1) << 8 |
                   (ushort)(SUB161(auVar7 >> 0x4f,0) & 1) << 9 |
                   (ushort)(SUB161(auVar7 >> 0x57,0) & 1) << 10 |
                   (ushort)(SUB161(auVar7 >> 0x5f,0) & 1) << 0xb |
                   (ushort)(SUB161(auVar7 >> 0x67,0) & 1) << 0xc |
                   (ushort)(SUB161(auVar7 >> 0x6f,0) & 1) << 0xd |
                   (ushort)(SUB161(auVar7 >> 0x77,0) & 1) << 0xe | (ushort)(auVar7[0xf] >> 7) << 0xf
                  ) != 0xffff;
  if (bVar6) {
    uVar3 = *(undefined4 *)((int)param_1 + 0xc);
    uVar4 = *(undefined4 *)((int)param_1 + 8);
    uVar5 = *param_1;
    *(undefined4 *)((int)param_2 + 4) = *(undefined4 *)((int)param_1 + 4);
    *(int *)param_2 = (int)uVar5;
    *(undefined4 *)((int)param_2 + 8) = uVar4;
    *(undefined4 *)((int)param_2 + 0xc) = uVar3;
  }
  else {
    *(undefined4 *)((int)param_1 + 8) = param_3._8_4_;
    *(undefined4 *)param_1 = (undefined4)param_3;
    *(undefined4 *)((int)param_1 + 0xc) = param_3._12_4_;
    *(undefined4 *)((int)param_1 + 4) = param_3._4_4_;
  }
  *pcVar1 = Unlocked;
  return (uint)!bVar6;
}


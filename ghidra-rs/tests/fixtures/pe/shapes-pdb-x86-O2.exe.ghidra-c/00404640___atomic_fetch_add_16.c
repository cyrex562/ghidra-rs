
undefined1 __cdecl
__atomic_fetch_add_16(ulong128 *param_1,ulong128 *param_2,ulong128 param_3,int param_4)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  
  pcVar1 = &spinlocks.list[0].v + ((uint)param_2 & 0x1f8) * 2;
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  uVar3 = (uint)*param_2;
  *(uint *)param_2 = (uint)param_3 + uVar3;
  uVar4 = *(uint *)((int)param_2 + 4);
  *(uint *)((int)param_2 + 4) = param_3._4_4_ + uVar4 + (uint)CARRY4((uint)param_3,uVar3);
  uVar5 = *(uint *)((int)param_2 + 8);
  uVar7 = (uint)(CARRY4(param_3._4_4_,uVar4) ||
                CARRY4(param_3._4_4_ + uVar4,(uint)CARRY4((uint)param_3,uVar3)));
  *(uint *)((int)param_2 + 8) = param_3._8_4_ + uVar5 + uVar7;
  iVar6 = *(int *)((int)param_2 + 0xc);
  *(uint *)((int)param_2 + 0xc) =
       param_3._12_4_ + iVar6 +
       (uint)(CARRY4(param_3._8_4_,uVar5) || CARRY4(param_3._8_4_ + uVar5,uVar7));
  *pcVar1 = Unlocked;
  *(uint *)((int)param_1 + 4) = uVar4;
  *(int *)((int)param_1 + 0xc) = iVar6;
  *(uint *)((int)param_1 + 8) = uVar5;
  *(uint *)param_1 = uVar3;
  return (char)param_1;
}


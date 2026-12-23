
undefined1 __cdecl
__atomic_fetch_sub_16(ulong128 *param_1,ulong128 *param_2,ulong128 param_3,int param_4)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  
  pcVar1 = &spinlocks.list[0].v + ((uint)param_2 & 0x1f8) * 2;
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  uVar11 = -param_3._4_4_ - (uint)((int)param_3 != 0);
  uVar3 = (uint)*param_2;
  uVar9 = (uint)(param_3._4_4_ != 0 || (uint)-param_3._4_4_ < (uint)((int)param_3 != 0));
  uVar10 = -param_3._8_4_ - uVar9;
  *(uint *)param_2 = -(int)param_3 + uVar3;
  uVar4 = *(uint *)((int)param_2 + 4);
  uVar7 = (uint)CARRY4(-(int)param_3,uVar3);
  uVar8 = uVar11 + uVar4;
  *(uint *)((int)param_2 + 4) = uVar8 + uVar7;
  uVar5 = *(uint *)((int)param_2 + 8);
  uVar7 = (uint)(CARRY4(uVar11,uVar4) || CARRY4(uVar8,uVar7));
  uVar8 = uVar10 + uVar5;
  *(uint *)((int)param_2 + 8) = uVar8 + uVar7;
  iVar6 = *(int *)((int)param_2 + 0xc);
  *(uint *)((int)param_2 + 0xc) =
       ((-(uint)(param_3._8_4_ != 0) - param_3._12_4_) - (uint)((uint)-param_3._8_4_ < uVar9)) +
       iVar6 + (uint)(CARRY4(uVar10,uVar5) || CARRY4(uVar8,uVar7));
  *pcVar1 = Unlocked;
  *(uint *)((int)param_1 + 8) = uVar5;
  *(int *)((int)param_1 + 0xc) = iVar6;
  *(uint *)((int)param_1 + 4) = uVar4;
  *(uint *)param_1 = uVar3;
  return (char)param_1;
}


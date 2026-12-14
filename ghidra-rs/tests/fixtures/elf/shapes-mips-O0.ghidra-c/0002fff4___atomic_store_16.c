
void __atomic_store_16(u128 *dst,u128 value)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar2;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
  pcVar2 = &spinlocks.list[0].v + ((uint)dst & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar1 = *pcVar2;
    *pcVar2 = Locked;
    SYNC(0);
  } while (cVar1 != Unlocked);
  *(undefined4 *)dst = (undefined4)value;
  *(undefined4 *)((int)dst + 4) = value._4_4_;
  *(int *)((int)dst + 8) = SUB164((undefined1  [16])value >> 0x40,0);
  *(int *)((int)dst + 0xc) = SUB164((undefined1  [16])value >> 0x60,0);
  SYNC(0);
  *pcVar2 = Unlocked;
  return;
}


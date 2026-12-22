
undefined8 readDbPage(long param_1)

{
  ushort uVar1;
  long lVar2;
  long *plVar3;
  uint uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  uint uVar7;
  long in_FS_OFFSET;
  int local_24;
  long local_20;
  
  lVar2 = *(long *)(param_1 + 0x28);
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_24 = 0;
  if (*(long *)(lVar2 + 0x120) == 0) {
LAB_0042c3a0:
    uVar6 = (**(code **)(**(long **)(lVar2 + 0x48) + 0x10))
                      (*(long **)(lVar2 + 0x48),*(undefined8 *)(param_1 + 8),*(long *)(lVar2 + 0xc0)
                       ,(ulong)(*(int *)(param_1 + 0x30) - 1) * *(long *)(lVar2 + 0xc0));
    if ((int)uVar6 != 0x20a) goto LAB_0042c382;
    if (*(int *)(param_1 + 0x30) != 1) {
      uVar6 = 0;
      goto LAB_0042c388;
    }
  }
  else {
    uVar6 = sqlite3WalFindFrame_constprop_0
                      (*(long *)(lVar2 + 0x120),*(undefined4 *)(param_1 + 0x30),&local_24);
    if ((int)uVar6 != 0) goto LAB_0042c388;
    if (local_24 == 0) goto LAB_0042c3a0;
    uVar1 = *(ushort *)(*(long *)(lVar2 + 0x120) + 0x56);
    plVar3 = *(long **)(*(long *)(lVar2 + 0x120) + 0x10);
    uVar7 = uVar1 & 0xfe00 | (uVar1 & 1) << 0x10;
    uVar4 = uVar7;
    if ((int)*(uint *)(lVar2 + 0xc0) < (int)uVar7) {
      uVar4 = *(uint *)(lVar2 + 0xc0);
    }
    uVar6 = (**(code **)(*plVar3 + 0x10))
                      (plVar3,*(undefined8 *)(param_1 + 8),uVar4,
                       (ulong)(local_24 - 1) * (long)(int)(uVar7 + 0x18) + 0x38);
LAB_0042c382:
    if (*(int *)(param_1 + 0x30) != 1) goto LAB_0042c388;
    if ((int)uVar6 != 0) {
      *(undefined4 *)(lVar2 + 0x88) = 0xffffffff;
      *(undefined4 *)(lVar2 + 0x8c) = 0xffffffff;
      *(undefined4 *)(lVar2 + 0x90) = 0xffffffff;
      *(undefined4 *)(lVar2 + 0x94) = 0xffffffff;
      goto LAB_0042c388;
    }
  }
  uVar5 = *(undefined8 *)(*(long *)(param_1 + 8) + 0x20);
  uVar6 = 0;
  *(undefined8 *)(lVar2 + 0x88) = *(undefined8 *)(*(long *)(param_1 + 8) + 0x18);
  *(undefined8 *)(lVar2 + 0x90) = uVar5;
LAB_0042c388:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar6;
}


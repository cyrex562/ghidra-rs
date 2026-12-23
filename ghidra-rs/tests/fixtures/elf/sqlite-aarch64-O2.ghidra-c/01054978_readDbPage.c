
void readDbPage(long param_1)

{
  uint uVar1;
  uint uVar2;
  undefined2 uVar3;
  int iVar4;
  int iVar5;
  long *plVar6;
  long lVar7;
  undefined8 uVar8;
  int local_24;
  
  lVar7 = *(long *)(param_1 + 0x28);
  local_24 = 0;
  if (*(long *)(lVar7 + 0x120) != 0) {
    iVar4 = sqlite3WalFindFrame(*(long *)(lVar7 + 0x120),*(undefined4 *)(param_1 + 0x30),&local_24);
    if (iVar4 != 0) {
      return;
    }
    if (local_24 != 0) {
      uVar3 = *(undefined2 *)(*(long *)(lVar7 + 0x120) + 0x56);
      plVar6 = *(long **)(*(long *)(lVar7 + 0x120) + 0x10);
      uVar1 = CONCAT22(uVar3,uVar3) & 0x1fe00;
      uVar2 = *(uint *)(lVar7 + 0xc0);
      if ((int)uVar1 <= (int)*(uint *)(lVar7 + 0xc0)) {
        uVar2 = uVar1;
      }
      iVar4 = (**(code **)(*plVar6 + 0x10))
                        (plVar6,*(undefined8 *)(param_1 + 8),uVar2,
                         (ulong)(uVar1 | 0x18) * (ulong)(local_24 - 1) + 0x38);
      goto LAB_01054a24;
    }
  }
  iVar5 = (**(code **)(**(long **)(lVar7 + 0x48) + 0x10))
                    (*(long **)(lVar7 + 0x48),*(undefined8 *)(param_1 + 8),*(long *)(lVar7 + 0xc0),
                     *(long *)(lVar7 + 0xc0) * (ulong)(*(int *)(param_1 + 0x30) - 1));
  iVar4 = 0;
  if (iVar5 != 0x20a) {
    iVar4 = iVar5;
  }
LAB_01054a24:
  if (*(int *)(param_1 + 0x30) == 1) {
    if (iVar4 == 0) {
      uVar8 = *(undefined8 *)(*(long *)(param_1 + 8) + 0x18);
      *(undefined8 *)(lVar7 + 0x90) = *(undefined8 *)(*(long *)(param_1 + 8) + 0x20);
      *(undefined8 *)(lVar7 + 0x88) = uVar8;
    }
    else {
      *(undefined8 *)(lVar7 + 0x88) = 0xffffffffffffffff;
      *(undefined8 *)(lVar7 + 0x90) = 0xffffffffffffffff;
    }
  }
  return;
}


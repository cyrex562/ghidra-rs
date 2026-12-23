
int FUN_140026590(longlong param_1)

{
  undefined2 uVar1;
  longlong lVar2;
  longlong *plVar3;
  uint uVar4;
  undefined8 uVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  uint local_1c;
  
  lVar2 = *(longlong *)(param_1 + 0x28);
  local_1c = 0;
  if (*(longlong *)(lVar2 + 0x120) != 0) {
    iVar6 = FUN_140023ee0(*(longlong *)(lVar2 + 0x120),*(int *)(param_1 + 0x30),&local_1c);
    if (iVar6 != 0) {
      return iVar6;
    }
    if (local_1c != 0) {
      uVar1 = *(undefined2 *)(*(longlong *)(lVar2 + 0x120) + 0x56);
      uVar8 = CONCAT22(uVar1,uVar1) & 0x1fe00;
      plVar3 = *(longlong **)(*(longlong *)(lVar2 + 0x120) + 0x10);
      uVar4 = uVar8;
      if ((int)*(uint *)(lVar2 + 0xc0) < (int)uVar8) {
        uVar4 = *(uint *)(lVar2 + 0xc0);
      }
      iVar6 = (**(code **)(*plVar3 + 0x10))
                        (plVar3,*(undefined8 *)(param_1 + 8),uVar4,
                         (ulonglong)(uVar8 + 0x18) * (ulonglong)(local_1c - 1) + 0x38);
      iVar7 = *(int *)(param_1 + 0x30);
      goto joined_r0x000140026653;
    }
  }
  iVar7 = (**(code **)(**(longlong **)(lVar2 + 0x48) + 0x10))
                    (*(longlong **)(lVar2 + 0x48),*(undefined8 *)(param_1 + 8),
                     *(longlong *)(lVar2 + 0xc0),
                     (ulonglong)(*(int *)(param_1 + 0x30) - 1) * *(longlong *)(lVar2 + 0xc0));
  iVar6 = 0;
  if (iVar7 != 0x20a) {
    iVar6 = iVar7;
  }
  iVar7 = *(int *)(param_1 + 0x30);
joined_r0x000140026653:
  if (iVar7 == 1) {
    if (iVar6 == 0) {
      uVar5 = *(undefined8 *)(*(longlong *)(param_1 + 8) + 0x20);
      *(undefined8 *)(lVar2 + 0x88) = *(undefined8 *)(*(longlong *)(param_1 + 8) + 0x18);
      *(undefined8 *)(lVar2 + 0x90) = uVar5;
      iVar6 = 0;
    }
    else {
      *(undefined4 *)(lVar2 + 0x88) = 0xffffffff;
      *(undefined4 *)(lVar2 + 0x8c) = 0xffffffff;
      *(undefined4 *)(lVar2 + 0x90) = 0xffffffff;
      *(undefined4 *)(lVar2 + 0x94) = 0xffffffff;
    }
  }
  return iVar6;
}


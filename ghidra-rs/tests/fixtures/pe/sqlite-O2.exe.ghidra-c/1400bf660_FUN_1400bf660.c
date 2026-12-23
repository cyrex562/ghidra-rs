
void FUN_1400bf660(longlong param_1)

{
  int iVar1;
  uint uVar2;
  uint *puVar3;
  uint uVar4;
  uint *puVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  int local_2c;
  
  local_2c = 0;
  if (*(longlong *)(param_1 + 0x10) != 0) {
    iVar1 = *(int *)(*(longlong *)(param_1 + 0x10) + 0x28);
    if (0 < iVar1) {
      local_2c = iVar1;
    }
  }
  if (*(longlong *)(param_1 + 0x18) != 0) {
    iVar1 = *(int *)(*(longlong *)(param_1 + 0x18) + 0x28);
    if (local_2c < iVar1) {
      local_2c = iVar1;
    }
  }
  uVar4 = *(uint *)(param_1 + 4);
  puVar3 = *(uint **)(param_1 + 0x20);
  if ((uVar4 & 0x800) != 0) {
    FUN_14009ba40((longlong)puVar3,&local_2c);
    goto LAB_1400bf7ae;
  }
  if (puVar3 == (uint *)0x0) goto LAB_1400bf7ae;
  uVar2 = *puVar3;
  if (0 < (int)uVar2) {
    puVar5 = puVar3 + 2;
    uVar8 = 0;
    do {
      if (*(longlong *)puVar5 != 0) {
        iVar1 = *(int *)(*(longlong *)puVar5 + 0x28);
        if (local_2c < iVar1) {
          local_2c = iVar1;
        }
      }
      uVar8 = uVar8 + 1;
      puVar5 = puVar5 + 8;
    } while (uVar8 < uVar2);
    if (uVar2 < 4) {
      uVar8 = 0;
      uVar7 = 0;
LAB_1400bf771:
      uVar6 = 0;
      do {
        uVar7 = uVar7 | *(uint *)(*(longlong *)((longlong)puVar3 + uVar6 + uVar8 * 0x20 + 8) + 4);
        uVar6 = uVar6 + 0x20;
      } while ((uVar2 & 3) << 5 != uVar6);
    }
    else {
      puVar5 = puVar3 + 0x1a;
      uVar8 = 0;
      uVar7 = 0;
      do {
        uVar7 = uVar7 | *(uint *)(*(longlong *)(puVar5 + -0x18) + 4) |
                *(uint *)(*(longlong *)(puVar5 + -0x10) + 4) |
                *(uint *)(*(longlong *)(puVar5 + -8) + 4) | *(uint *)(*(longlong *)puVar5 + 4);
        uVar8 = uVar8 + 4;
        puVar5 = puVar5 + 0x20;
      } while ((uVar2 & 0x7ffffffc) != uVar8);
      if ((uVar2 & 3) != 0) goto LAB_1400bf771;
    }
    uVar4 = uVar4 | uVar7 & 0x200104;
  }
  *(uint *)(param_1 + 4) = uVar4;
LAB_1400bf7ae:
  *(int *)(param_1 + 0x28) = local_2c + 1;
  return;
}


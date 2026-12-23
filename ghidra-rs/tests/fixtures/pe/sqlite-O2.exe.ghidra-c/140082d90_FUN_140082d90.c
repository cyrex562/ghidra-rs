
undefined8 FUN_140082d90(undefined8 *param_1,int *param_2)

{
  longlong lVar1;
  uint uVar2;
  int iVar3;
  longlong *plVar4;
  longlong lVar5;
  uint uVar6;
  longlong *plVar7;
  longlong *local_70;
  code *local_68;
  code *local_60;
  undefined8 local_58;
  undefined8 *local_48;
  
  if (param_2 != (int *)0x0) {
    plVar4 = (longlong *)*param_1;
    local_68 = FUN_140082ec0;
    local_60 = FUN_1400853e0;
    local_58 = 0;
    uVar6 = *(uint *)(param_1 + 5) & 0x8009010;
    uVar2 = *(uint *)(param_1 + 5) & 0xf7ff6fef;
    *(uint *)(param_1 + 5) = uVar2;
    iVar3 = *param_2;
    if (0 < iVar3) {
      plVar7 = (longlong *)(param_2 + 2);
      lVar5 = 0;
      local_70 = plVar4;
      local_48 = param_1;
      do {
        lVar1 = *plVar7;
        if (lVar1 != 0) {
          iVar3 = *(int *)((longlong)plVar4 + 0x114) + *(int *)(lVar1 + 0x28);
          *(int *)((longlong)plVar4 + 0x114) = iVar3;
          if (*(int *)(*plVar4 + 0x94) < iVar3) {
            FUN_1400117e0(plVar4);
            return 2;
          }
          FUN_14007c080((longlong)&local_70,lVar1);
          *(int *)((longlong)local_70 + 0x114) =
               *(int *)((longlong)local_70 + 0x114) - *(int *)(lVar1 + 0x28);
          uVar2 = *(uint *)(param_1 + 5);
          if ((uVar2 & 0x8009010) != 0) {
            *(uint *)(lVar1 + 4) = *(uint *)(lVar1 + 4) | uVar2 & 0x8010;
            uVar6 = uVar6 | uVar2 & 0x8009010;
            uVar2 = uVar2 & 0xf7ff6fef;
            *(uint *)(param_1 + 5) = uVar2;
          }
          if (0 < (int)local_70[6]) {
            return 2;
          }
          iVar3 = *param_2;
          plVar4 = local_70;
        }
        lVar5 = lVar5 + 1;
        plVar7 = plVar7 + 4;
      } while (lVar5 < iVar3);
    }
    *(uint *)(param_1 + 5) = uVar2 | uVar6;
  }
  return 0;
}


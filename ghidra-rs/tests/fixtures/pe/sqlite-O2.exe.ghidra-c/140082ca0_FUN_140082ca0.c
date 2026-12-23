
bool FUN_140082ca0(undefined8 *param_1,longlong param_2)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  int iVar4;
  longlong *local_50;
  code *local_48;
  code *local_40;
  undefined8 local_38;
  undefined8 *local_28;
  
  if (param_2 == 0) {
    bVar3 = false;
  }
  else {
    uVar1 = *(uint *)(param_1 + 5);
    *(uint *)(param_1 + 5) = uVar1 & 0xf7ff6fef;
    local_50 = (longlong *)*param_1;
    local_48 = FUN_140082ec0;
    local_40 = (code *)0x0;
    if ((uVar1 & 0x80000) == 0) {
      local_40 = FUN_1400853e0;
    }
    local_38 = 0;
    iVar4 = *(int *)((longlong)local_50 + 0x114) + *(int *)(param_2 + 0x28);
    *(int *)((longlong)local_50 + 0x114) = iVar4;
    local_28 = param_1;
    if (*(int *)(*local_50 + 0x94) < iVar4) {
      FUN_1400117e0(local_50);
      bVar3 = true;
    }
    else {
      FUN_14007c080((longlong)&local_50,param_2);
      *(int *)((longlong)local_50 + 0x114) =
           *(int *)((longlong)local_50 + 0x114) - *(int *)(param_2 + 0x28);
      uVar2 = *(uint *)(param_1 + 5);
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | uVar2 & 0x8010;
      *(uint *)(param_1 + 5) = uVar1 & 0x8009010 | uVar2;
      bVar3 = true;
      if (*(int *)((longlong)param_1 + 0x24) < 1) {
        bVar3 = 0 < (int)local_50[6];
      }
    }
  }
  return bVar3;
}


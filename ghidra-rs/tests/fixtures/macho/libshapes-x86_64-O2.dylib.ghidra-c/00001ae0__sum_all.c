
int _sum_all(uint param_1)

{
  int iVar1;
  int *piVar2;
  ulong uVar3;
  int *piVar4;
  uint uVar5;
  int *piVar6;
  int *piVar7;
  int iStack0000000000000008;
  int local_d8 [44];
  uint local_28;
  
  piVar2 = &iStack0000000000000008;
  if ((int)param_1 < 1) {
    iVar1 = 0;
  }
  else {
    local_28 = 8;
    iVar1 = 0;
    if (param_1 != 1) {
      uVar5 = param_1 & 0x7ffffffe;
      iVar1 = 0;
      do {
        if (local_28 < 0x29) {
          uVar3 = (ulong)local_28;
          local_28 = local_28 + 8;
          piVar4 = (int *)((long)local_d8 + uVar3);
          piVar7 = piVar2;
        }
        else {
          piVar7 = piVar2 + 2;
          piVar4 = piVar2;
        }
        if (local_28 < 0x29) {
          piVar6 = (int *)((long)local_d8 + (ulong)local_28);
          local_28 = local_28 + 8;
          piVar2 = piVar7;
        }
        else {
          piVar2 = piVar7 + 2;
          piVar6 = piVar7;
        }
        iVar1 = iVar1 + *piVar4 + *piVar6;
        uVar5 = uVar5 - 2;
      } while (uVar5 != 0);
      if ((param_1 & 1) == 0) {
        return iVar1;
      }
    }
    if (local_28 < 0x29) {
      piVar2 = (int *)((long)local_d8 + (ulong)local_28);
    }
    iVar1 = iVar1 + *piVar2;
  }
  return iVar1;
}


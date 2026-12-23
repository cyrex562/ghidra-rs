
undefined8 FUN_140089f60(longlong *param_1,longlong param_2,int *param_3)

{
  ushort uVar1;
  int *piVar2;
  bool bVar3;
  int iVar4;
  undefined8 uVar5;
  int *piVar6;
  int iVar7;
  
  uVar5 = 0;
  if (((param_3 != (int *)0x0) && (*(char *)(*param_1 + 99) == '\0')) &&
     (*(byte *)((longlong)param_1 + 0x10c) < 2)) {
    iVar4 = *param_3;
    if (*(int *)(*param_1 + 0x90) < iVar4) {
      FUN_1400117e0(param_1);
LAB_140089fc0:
      uVar5 = 1;
    }
    else if (0 < iVar4) {
      piVar2 = *(int **)(param_2 + 0x20);
      piVar6 = param_3 + 2;
      iVar7 = 1;
      do {
        uVar1 = *(ushort *)(piVar6 + 6);
        if (uVar1 != 0) {
          if (*piVar2 < (int)(uint)uVar1) {
            FUN_1400117e0(param_1);
            goto LAB_140089fc0;
          }
          FUN_140085e90(param_1,(longlong)piVar2,uVar1 - 1,*(char **)piVar6,0);
          iVar4 = *param_3;
        }
        piVar6 = piVar6 + 8;
        bVar3 = iVar7 < iVar4;
        iVar7 = iVar7 + 1;
      } while (bVar3);
    }
  }
  return uVar5;
}



void FUN_140081cc0(longlong *param_1,longlong param_2,longlong param_3,char *param_4)

{
  int *piVar1;
  ushort uVar2;
  uint uVar3;
  longlong lVar4;
  int *piVar5;
  undefined8 *puVar6;
  int iVar7;
  
  piVar5 = *(int **)(param_2 + 0x50);
  uVar2 = *(ushort *)(param_3 + 0x10);
  if ((uVar2 == 0) || (piVar5 == (int *)0x0)) {
    if (piVar5 == (int *)0x0) {
      *(undefined2 *)(param_3 + 0x10) = 1;
      puVar6 = FUN_1400b0080(*param_1,param_4);
      *(undefined8 **)(param_2 + 0x50) = puVar6;
      return;
    }
    iVar7 = *piVar5;
  }
  else {
    iVar7 = *piVar5;
    uVar3 = (uint)uVar2;
    if ((int)uVar3 <= iVar7) {
      if (*(char **)(piVar5 + (ulonglong)uVar2 * 8 + -6) != (char *)0x0) {
        FUN_14004fd70(*param_1,*(char **)(piVar5 + (ulonglong)uVar2 * 8 + -6));
        uVar3 = (uint)*(ushort *)(param_3 + 0x10);
      }
      *(char **)((longlong)piVar5 + ((ulonglong)(uVar3 << 5) - 0x18)) = param_4;
      return;
    }
  }
  *(short *)(param_3 + 0x10) = (short)(iVar7 + 1);
  if (iVar7 < piVar5[1]) {
    *piVar5 = iVar7 + 1;
    lVar4 = (longlong)iVar7;
    piVar1 = piVar5 + lVar4 * 8 + 4;
    piVar1[0] = 0;
    piVar1[1] = 0;
    piVar1[2] = 0;
    piVar1[3] = 0;
    (piVar5 + lVar4 * 8 + 8)[0] = 0;
    (piVar5 + lVar4 * 8 + 8)[1] = 0;
    *(char **)(piVar5 + lVar4 * 8 + 2) = param_4;
    *(int **)(param_2 + 0x50) = piVar5;
  }
  else {
    piVar5 = FUN_1400b0150(*param_1,piVar5,param_4);
    *(int **)(param_2 + 0x50) = piVar5;
  }
  return;
}


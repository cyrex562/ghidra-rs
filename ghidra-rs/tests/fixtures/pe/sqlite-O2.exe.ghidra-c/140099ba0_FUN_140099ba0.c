
undefined8 FUN_140099ba0(longlong *param_1,char *param_2)

{
  int *piVar1;
  int iVar2;
  longlong *plVar3;
  char *pcVar4;
  int *piVar5;
  undefined8 *puVar6;
  longlong lVar7;
  longlong lVar8;
  
  if ((param_2[5] & 0x60U) != 0) {
    return 0;
  }
  lVar7 = *(longlong *)(param_2 + 0x38);
  if (lVar7 == 0) {
    return 0;
  }
  plVar3 = (longlong *)*param_1;
  if (*param_2 == -0x58) {
    lVar8 = (longlong)*(short *)(param_2 + 0x32) * 0x20;
    if (*(char **)(*(longlong *)(lVar7 + 0x20) + 8 + lVar8) != param_2) {
      return 0;
    }
    pcVar4 = FUN_14007fd20(*plVar3,param_2,0,(undefined8 *)0x0);
    if (pcVar4 == (char *)0x0) {
      return 0;
    }
    *(char **)(*(longlong *)(lVar7 + 0x20) + 8 + lVar8) = pcVar4;
    piVar5 = (int *)plVar3[0xb];
    if (piVar5 == (int *)0x0) {
      puVar6 = FUN_1400b0080(*plVar3,pcVar4);
      plVar3[0xb] = (longlong)puVar6;
      return 0;
    }
    iVar2 = *piVar5;
    if (piVar5[1] <= iVar2) {
      piVar5 = FUN_1400b0150(*plVar3,piVar5,pcVar4);
      plVar3[0xb] = (longlong)piVar5;
      return 0;
    }
  }
  else {
    lVar8 = (longlong)*(short *)(param_2 + 0x32) * 0x20;
    if (*(char **)(*(longlong *)(lVar7 + 0x30) + lVar8) != param_2) {
      return 0;
    }
    pcVar4 = FUN_14007fd20(*plVar3,param_2,0,(undefined8 *)0x0);
    if (pcVar4 == (char *)0x0) {
      return 0;
    }
    *(char **)(*(longlong *)(lVar7 + 0x30) + lVar8) = pcVar4;
    piVar5 = (int *)plVar3[0xb];
    if (piVar5 == (int *)0x0) {
      piVar5 = (int *)FUN_1400b0080(*plVar3,pcVar4);
      goto LAB_140099cae;
    }
    iVar2 = *piVar5;
    if (piVar5[1] <= iVar2) {
      piVar5 = FUN_1400b0150(*plVar3,piVar5,pcVar4);
      goto LAB_140099cae;
    }
  }
  lVar7 = (longlong)iVar2;
  *piVar5 = iVar2 + 1;
  piVar1 = piVar5 + lVar7 * 8 + 4;
  piVar1[0] = 0;
  piVar1[1] = 0;
  piVar1[2] = 0;
  piVar1[3] = 0;
  (piVar5 + lVar7 * 8 + 8)[0] = 0;
  (piVar5 + lVar7 * 8 + 8)[1] = 0;
  *(char **)(piVar5 + lVar7 * 8 + 2) = pcVar4;
LAB_140099cae:
  plVar3[0xb] = (longlong)piVar5;
  return 0;
}


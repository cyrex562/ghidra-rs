
undefined8 * FUN_1400691f0(longlong *param_1,int param_2,int *param_3)

{
  char *pcVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  int iVar4;
  longlong lVar5;
  int *piVar6;
  
  if (0 < *param_3) {
    piVar6 = param_3 + 2;
    puVar3 = (undefined8 *)0x0;
    lVar5 = 0;
    do {
      pcVar1 = *(char **)piVar6;
      iVar4 = 1;
      if (*pcVar1 == -0x50) {
        iVar4 = **(int **)(pcVar1 + 0x20);
      }
      if (iVar4 != param_2) {
        FUN_1400117e0(param_1);
        break;
      }
      puVar2 = FUN_140061fe0(param_1,*(undefined8 **)(pcVar1 + 0x20),(undefined8 *)0x0,0,0,0,0,0x200
                             ,0);
      pcVar1[0x20] = '\0';
      pcVar1[0x21] = '\0';
      pcVar1[0x22] = '\0';
      pcVar1[0x23] = '\0';
      pcVar1[0x24] = '\0';
      pcVar1[0x25] = '\0';
      pcVar1[0x26] = '\0';
      pcVar1[0x27] = '\0';
      if (puVar2 == (undefined8 *)0x0) {
        puVar2 = puVar3;
      }
      else if (puVar3 != (undefined8 *)0x0) {
        *(undefined1 *)puVar2 = 0x86;
        puVar2[10] = puVar3;
      }
      puVar3 = puVar2;
      lVar5 = lVar5 + 1;
      piVar6 = piVar6 + 8;
    } while (lVar5 < *param_3);
    if (puVar3 != (undefined8 *)0x0) {
      if (puVar3[10] != 0) {
        *(byte *)((longlong)puVar3 + 5) = *(byte *)((longlong)puVar3 + 5) | 4;
      }
      goto LAB_1400692f5;
    }
  }
  puVar3 = (undefined8 *)0x0;
LAB_1400692f5:
  FUN_140055d40(*param_1,param_3);
  return puVar3;
}


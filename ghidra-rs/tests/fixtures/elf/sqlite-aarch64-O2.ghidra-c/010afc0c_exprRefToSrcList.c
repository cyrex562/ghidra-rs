
undefined8 exprRefToSrcList(long param_1,char *param_2)

{
  ushort uVar1;
  long lVar2;
  int *piVar3;
  ulong uVar4;
  long lVar5;
  uint *puVar6;
  
  if ((*param_2 == -0x58) || (*param_2 == -0x5a)) {
    lVar2 = *(long *)(param_1 + 0x28);
    puVar6 = *(uint **)(lVar2 + 8);
    if (puVar6 != (uint *)0x0) {
      uVar4 = (ulong)*puVar6;
      if (0 < (int)*puVar6) {
        puVar6 = puVar6 + 0x12;
        do {
          if (*(uint *)(param_2 + 0x2c) == *puVar6) {
            uVar1 = 1;
            goto LAB_010afc84;
          }
          uVar4 = uVar4 - 1;
          puVar6 = puVar6 + 0x1c;
        } while (uVar4 != 0);
      }
    }
    lVar5 = *(long *)(lVar2 + 0x10);
    if (0 < lVar5) {
      piVar3 = *(int **)(lVar2 + 0x18);
      do {
        if (*piVar3 == *(int *)(param_2 + 0x2c)) {
          return 0;
        }
        lVar5 = lVar5 + -1;
        piVar3 = piVar3 + 1;
      } while (lVar5 != 0);
    }
    uVar1 = 2;
LAB_010afc84:
    *(ushort *)(param_1 + 0x24) = *(ushort *)(param_1 + 0x24) | uVar1;
  }
  return 0;
}


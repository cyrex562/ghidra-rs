
undefined8 propagateConstantExprRewrite(long param_1,byte *param_2)

{
  uint uVar1;
  bool bVar2;
  char cVar3;
  undefined8 uVar4;
  byte *pbVar5;
  long *plVar6;
  long lVar7;
  char *pcVar8;
  ulong uVar9;
  char *pcVar10;
  undefined8 *puVar11;
  char *pcVar12;
  
  puVar11 = *(undefined8 **)(param_1 + 0x28);
  if (*(int *)(puVar11 + 3) == 0) {
    bVar2 = true;
  }
  else {
    if ((*param_2 - 0x35 < 5) || (*param_2 == 0x2d)) {
      pcVar8 = (char *)puVar11[1];
      if (*pcVar8 != '\0') {
        return 1;
      }
      pcVar12 = *(char **)(param_2 + 0x10);
      if (((*pcVar12 == -0x5a) && (uVar1 = *(uint *)(pcVar12 + 4), (uVar1 & 9) == 0)) &&
         (uVar9 = (ulong)*(uint *)(puVar11 + 2), 0 < (int)*(uint *)(puVar11 + 2))) {
        plVar6 = (long *)(puVar11[4] + 8);
        do {
          pcVar10 = (char *)plVar6[-1];
          if (((pcVar10 != pcVar12) && (*(int *)(pcVar10 + 0x2c) == *(int *)(pcVar12 + 0x2c))) &&
             (*(short *)(pcVar10 + 0x30) == *(short *)(pcVar12 + 0x30))) {
            lVar7 = *plVar6;
            *(int *)((long)puVar11 + 0x14) = *(int *)((long)puVar11 + 0x14) + 1;
            *(uint *)(pcVar12 + 4) = uVar1 & 0xff7ffff6 | 8;
            if (lVar7 == 0) {
              uVar4 = 0;
            }
            else {
              uVar4 = exprDup(*(undefined8 *)*puVar11,lVar7,0,0);
              pcVar8 = (char *)puVar11[1];
            }
            *(undefined8 *)(pcVar12 + 0x10) = uVar4;
            if (*pcVar8 != '\0') {
              return 1;
            }
            break;
          }
          uVar9 = uVar9 - 1;
          plVar6 = plVar6 + 2;
        } while (uVar9 != 0);
      }
      cVar3 = sqlite3ExprAffinity(*(undefined8 *)(param_2 + 0x10));
      if (((cVar3 != 'B') && (pcVar8 = *(char **)(param_2 + 0x18), *pcVar8 == -0x5a)) &&
         ((uVar1 = *(uint *)(pcVar8 + 4), (uVar1 & 9) == 0 &&
          (uVar9 = (ulong)*(uint *)(puVar11 + 2), 0 < (int)*(uint *)(puVar11 + 2))))) {
        plVar6 = (long *)(puVar11[4] + 8);
        do {
          pcVar12 = (char *)plVar6[-1];
          if (((pcVar12 != pcVar8) && (*(int *)(pcVar12 + 0x2c) == *(int *)(pcVar8 + 0x2c))) &&
             (*(short *)(pcVar12 + 0x30) == *(short *)(pcVar8 + 0x30))) {
            lVar7 = *plVar6;
            *(int *)((long)puVar11 + 0x14) = *(int *)((long)puVar11 + 0x14) + 1;
            *(uint *)(pcVar8 + 4) = uVar1 & 0xff7ffff6 | 8;
            if (lVar7 == 0) {
              pcVar8[0x10] = '\0';
              pcVar8[0x11] = '\0';
              pcVar8[0x12] = '\0';
              pcVar8[0x13] = '\0';
              pcVar8[0x14] = '\0';
              pcVar8[0x15] = '\0';
              pcVar8[0x16] = '\0';
              pcVar8[0x17] = '\0';
            }
            else {
              uVar4 = exprDup(*(undefined8 *)*puVar11,lVar7,0,0);
              *(undefined8 *)(pcVar8 + 0x10) = uVar4;
            }
            break;
          }
          uVar9 = uVar9 - 1;
          plVar6 = plVar6 + 2;
        } while (uVar9 != 0);
      }
    }
    bVar2 = *(int *)(puVar11 + 3) == 0;
  }
  if (*(char *)puVar11[1] == '\0') {
    if ((*param_2 != 0xa6) || (uVar1 = *(uint *)(param_2 + 4), (uVar1 & 9) != 0)) {
      return 0;
    }
    uVar9 = (ulong)*(uint *)(puVar11 + 2);
    if (0 < (int)*(uint *)(puVar11 + 2)) {
      plVar6 = (long *)(puVar11[4] + 8);
      while (((pbVar5 = (byte *)plVar6[-1], pbVar5 == param_2 ||
              (*(int *)(pbVar5 + 0x2c) != *(int *)(param_2 + 0x2c))) ||
             (*(short *)(pbVar5 + 0x30) != *(short *)(param_2 + 0x30)))) {
        uVar9 = uVar9 - 1;
        plVar6 = plVar6 + 2;
        if (uVar9 == 0) {
          return 1;
        }
      }
      if ((bVar2) || (cVar3 = sqlite3ExprAffinity(), cVar3 != 'A')) {
        lVar7 = *plVar6;
        *(int *)((long)puVar11 + 0x14) = *(int *)((long)puVar11 + 0x14) + 1;
        *(uint *)(param_2 + 4) = uVar1 & 0xff7ffff6 | 8;
        if (lVar7 == 0) {
          uVar4 = 0;
        }
        else {
          uVar4 = exprDup(*(undefined8 *)*puVar11,lVar7,0,0);
        }
        *(undefined8 *)(param_2 + 0x10) = uVar4;
        return 1;
      }
    }
  }
  return 1;
}



undefined8 FUN_14009b640(longlong param_1,byte *param_2,longlong param_3)

{
  uint uVar1;
  undefined8 *puVar2;
  byte *pbVar3;
  uint *puVar4;
  char *pcVar5;
  char *pcVar6;
  char *pcVar7;
  undefined8 uVar8;
  longlong lVar9;
  longlong lVar10;
  
  puVar2 = *(undefined8 **)(param_1 + 0x28);
  if (*(int *)(puVar2 + 3) == 0) {
    uVar8 = CONCAT71((int7)((ulonglong)param_3 >> 8),1);
  }
  else {
    if ((*param_2 - 0x35 < 5) || (*param_2 == 0x2d)) {
      pcVar6 = (char *)puVar2[1];
      if (*pcVar6 != '\0') {
        return 1;
      }
      pcVar5 = *(char **)(param_2 + 0x10);
      if (((*pcVar5 == -0x5a) && (uVar1 = *(uint *)(pcVar5 + 4), (uVar1 & 9) == 0)) &&
         (0 < (longlong)*(int *)(puVar2 + 2))) {
        param_3 = puVar2[4];
        lVar9 = 0;
        do {
          pcVar7 = *(char **)(param_3 + lVar9);
          if (((pcVar7 != pcVar5) && (*(int *)(pcVar7 + 0x2c) == *(int *)(pcVar5 + 0x2c))) &&
             (*(short *)(pcVar7 + 0x30) == *(short *)(pcVar5 + 0x30))) {
            *(int *)((longlong)puVar2 + 0x14) = *(int *)((longlong)puVar2 + 0x14) + 1;
            *(uint *)(pcVar5 + 4) = uVar1 & 0xff7ffff6 | 8;
            pcVar7 = *(char **)(param_3 + 8 + lVar9);
            if (pcVar7 == (char *)0x0) {
              pcVar7 = (char *)0x0;
              param_3 = 0;
            }
            else {
              param_3 = 0;
              pcVar7 = FUN_14007fd20(*(longlong *)*puVar2,pcVar7,0,(undefined8 *)0x0);
              pcVar6 = (char *)puVar2[1];
            }
            *(char **)(pcVar5 + 0x10) = pcVar7;
            if (*pcVar6 != '\0') {
              return 1;
            }
            break;
          }
          lVar9 = lVar9 + 0x10;
        } while ((longlong)*(int *)(puVar2 + 2) * 0x10 != lVar9);
      }
      puVar4 = FUN_14007bd30(*(char **)(param_2 + 0x10),param_2,param_3,pcVar6);
      if ((((char)puVar4 != 'B') && (pcVar6 = *(char **)(param_2 + 0x18), *pcVar6 == -0x5a)) &&
         ((uVar1 = *(uint *)(pcVar6 + 4), (uVar1 & 9) == 0 &&
          (param_3 = (longlong)*(int *)(puVar2 + 2), 0 < param_3)))) {
        lVar9 = puVar2[4];
        param_3 = param_3 * 0x10;
        lVar10 = 0;
        do {
          pcVar5 = *(char **)(lVar9 + lVar10);
          if (((pcVar5 != pcVar6) && (*(int *)(pcVar5 + 0x2c) == *(int *)(pcVar6 + 0x2c))) &&
             (*(short *)(pcVar5 + 0x30) == *(short *)(pcVar6 + 0x30))) {
            *(int *)((longlong)puVar2 + 0x14) = *(int *)((longlong)puVar2 + 0x14) + 1;
            *(uint *)(pcVar6 + 4) = uVar1 & 0xff7ffff6 | 8;
            pcVar5 = *(char **)(lVar9 + 8 + lVar10);
            if (pcVar5 == (char *)0x0) {
              pcVar6[0x10] = '\0';
              pcVar6[0x11] = '\0';
              pcVar6[0x12] = '\0';
              pcVar6[0x13] = '\0';
              pcVar6[0x14] = '\0';
              pcVar6[0x15] = '\0';
              pcVar6[0x16] = '\0';
              pcVar6[0x17] = '\0';
            }
            else {
              param_3 = 0;
              pcVar5 = FUN_14007fd20(*(longlong *)*puVar2,pcVar5,0,(undefined8 *)0x0);
              *(char **)(pcVar6 + 0x10) = pcVar5;
            }
            break;
          }
          lVar10 = lVar10 + 0x10;
        } while (param_3 != lVar10);
      }
    }
    uVar8 = CONCAT71((int7)((ulonglong)param_3 >> 8),*(int *)(puVar2 + 3) == 0);
  }
  if (*(char *)puVar2[1] == '\0') {
    if (*param_2 != 0xa6) {
      return 0;
    }
    uVar1 = *(uint *)(param_2 + 4);
    if ((uVar1 & 9) != 0) {
      return 0;
    }
    if (0 < (longlong)*(int *)(puVar2 + 2)) {
      lVar9 = puVar2[4];
      lVar10 = 0;
      do {
        pbVar3 = *(byte **)(lVar9 + lVar10);
        if (((pbVar3 != param_2) && (*(int *)(pbVar3 + 0x2c) == *(int *)(param_2 + 0x2c))) &&
           (*(ushort *)(pbVar3 + 0x30) == *(ushort *)(param_2 + 0x30))) {
          if (((char)uVar8 == '\0') &&
             (puVar4 = FUN_14007bd30((char *)pbVar3,param_2,uVar8,
                                     (ulonglong)*(ushort *)(pbVar3 + 0x30)), (char)puVar4 == 'A')) {
            return 1;
          }
          *(int *)((longlong)puVar2 + 0x14) = *(int *)((longlong)puVar2 + 0x14) + 1;
          *(uint *)(param_2 + 4) = uVar1 & 0xff7ffff6 | 8;
          pcVar6 = *(char **)(lVar9 + 8 + lVar10);
          if (pcVar6 == (char *)0x0) {
            param_2[0x10] = 0;
            param_2[0x11] = 0;
            param_2[0x12] = 0;
            param_2[0x13] = 0;
            param_2[0x14] = 0;
            param_2[0x15] = 0;
            param_2[0x16] = 0;
            param_2[0x17] = 0;
            return 1;
          }
          pcVar6 = FUN_14007fd20(*(longlong *)*puVar2,pcVar6,0,(undefined8 *)0x0);
          *(char **)(param_2 + 0x10) = pcVar6;
          return 1;
        }
        lVar10 = lVar10 + 0x10;
      } while ((longlong)*(int *)(puVar2 + 2) * 0x10 != lVar10);
    }
  }
  return 1;
}


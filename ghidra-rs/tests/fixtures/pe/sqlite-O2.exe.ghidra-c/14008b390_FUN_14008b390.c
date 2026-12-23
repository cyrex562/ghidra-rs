
undefined8 FUN_14008b390(longlong *param_1,longlong param_2)

{
  byte bVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  bool bVar4;
  int iVar5;
  int *piVar6;
  int *piVar7;
  longlong lVar8;
  longlong lVar9;
  longlong lVar10;
  longlong *plVar11;
  uint uVar12;
  uint local_44;
  
  puVar2 = (undefined8 *)param_1[5];
  lVar8 = puVar2[9];
  lVar9 = *(longlong *)*puVar2;
  local_44 = 0xffffffff;
  if (lVar8 != 0) {
    uVar12 = *(int *)(lVar9 + 0x28) - 1;
    if (*(int *)(lVar9 + 0x28) < 1) {
LAB_14008b482:
      local_44 = uVar12;
    }
    else {
      plVar11 = (longlong *)((ulonglong)uVar12 * 0x20 + *(longlong *)(lVar9 + 0x20));
      do {
        if (*plVar11 != 0) {
          lVar10 = 0;
          do {
            bVar1 = *(byte *)(*plVar11 + lVar10);
            if (bVar1 == *(byte *)(lVar8 + lVar10)) {
              if ((ulonglong)bVar1 == 0) goto LAB_14008b482;
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(lVar8 + lVar10)]) break;
            lVar10 = lVar10 + 1;
          } while( true );
        }
        if (uVar12 == 0) {
          lVar10 = 0;
          do {
            bVar1 = (&DAT_1400ff83a)[lVar10];
            if (bVar1 == *(byte *)(lVar8 + lVar10)) {
              if ((ulonglong)bVar1 == 0) {
                local_44 = 0;
                goto LAB_14008b48f;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(lVar8 + lVar10)]) break;
            lVar10 = lVar10 + 1;
          } while( true );
        }
        plVar11 = plVar11 + -4;
        bVar4 = 0 < (int)uVar12;
        uVar12 = uVar12 - 1;
      } while (bVar4);
    }
  }
LAB_14008b48f:
  piVar6 = *(int **)(param_2 + 0x28);
  if (piVar6 != (int *)0x0) {
    if (0 < *piVar6) {
      piVar7 = piVar6 + 2;
      lVar8 = 0;
      do {
        if (*(char *)(puVar2 + 8) == '\0') {
          puVar3 = *(undefined8 **)(piVar7 + 2);
          if (puVar3 == (undefined8 *)0x0) {
            uVar12 = piVar7[0x10];
          }
          else {
            uVar12 = *(int *)(lVar9 + 0x28) - 1;
            if (0 < *(int *)(lVar9 + 0x28)) {
              plVar11 = (longlong *)((ulonglong)uVar12 * 0x20 + *(longlong *)(lVar9 + 0x20));
              do {
                if (*plVar11 != 0) {
                  lVar10 = 0;
                  do {
                    bVar1 = *(byte *)(*plVar11 + lVar10);
                    if (bVar1 == *(byte *)((longlong)puVar3 + lVar10)) {
                      if ((ulonglong)bVar1 == 0) goto LAB_14008b5c3;
                    }
                    else if ((&DAT_1400fd2b0)[bVar1] !=
                             (&DAT_1400fd2b0)[*(byte *)((longlong)puVar3 + lVar10)]) break;
                    lVar10 = lVar10 + 1;
                  } while( true );
                }
                if (uVar12 == 0) {
                  lVar10 = 0;
                  do {
                    bVar1 = (&DAT_1400ff83a)[lVar10];
                    if (bVar1 == *(byte *)((longlong)puVar3 + lVar10)) {
                      if ((ulonglong)bVar1 == 0) {
                        uVar12 = 0;
                        goto LAB_14008b5c3;
                      }
                    }
                    else if ((&DAT_1400fd2b0)[bVar1] !=
                             (&DAT_1400fd2b0)[*(byte *)((longlong)puVar3 + lVar10)]) break;
                    lVar10 = lVar10 + 1;
                  } while( true );
                }
                plVar11 = plVar11 + -4;
                bVar4 = 0 < (int)uVar12;
                uVar12 = uVar12 - 1;
              } while (bVar4);
              uVar12 = 0xffffffff;
            }
LAB_14008b5c3:
            if (local_44 != uVar12) {
              FUN_1400117e0((longlong *)*puVar2);
              return 2;
            }
            if (lVar9 == 0) {
LAB_14008b608:
              if (DAT_14011ca28 != 0) {
                iVar5 = (*DAT_14011ca60)(puVar3);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(puVar3);
            }
            else if (*(longlong *)(lVar9 + 0x300) == 0) {
              if (*(undefined8 **)(lVar9 + 0x1f0) <= puVar3) goto LAB_14008b608;
              if (puVar3 < *(undefined8 **)(lVar9 + 0x1e0)) {
                if (puVar3 < *(undefined8 **)(lVar9 + 0x1e8)) goto LAB_14008b608;
                *puVar3 = *(undefined8 *)(lVar9 + 0x1c8);
                *(undefined8 **)(lVar9 + 0x1c8) = puVar3;
              }
              else {
                *puVar3 = *(undefined8 *)(lVar9 + 0x1d8);
                *(undefined8 **)(lVar9 + 0x1d8) = puVar3;
              }
            }
            else {
              FUN_14001cf80(lVar9,(ulonglong)puVar3);
            }
            piVar7[2] = 0;
            piVar7[3] = 0;
            uVar12 = piVar7[0x10] | 0x100;
            piVar7[0x10] = uVar12;
          }
          *(undefined8 *)piVar7 = puVar2[7];
          piVar7[0x10] = uVar12 | 0x40;
        }
        if ((*(longlong *)(piVar6 + lVar8 * 0x1c + 0x14) != 0) &&
           (uVar12 = FUN_14007c080((longlong)(puVar2 + 1),
                                   *(longlong *)(piVar6 + lVar8 * 0x1c + 0x14)), uVar12 != 0)) {
          return 2;
        }
        lVar8 = lVar8 + 1;
        piVar7 = piVar7 + 0x1c;
      } while (lVar8 < *piVar6);
    }
    piVar6 = *(int **)(param_2 + 0x68);
    if (piVar6 != (int *)0x0) {
      if (*piVar6 < 1) {
        return 0;
      }
      lVar8 = 0x20;
      lVar9 = 0;
      do {
        uVar12 = FUN_14007c190(param_1,*(longlong *)((longlong)piVar6 + lVar8));
        if (uVar12 != 0) {
          return 2;
        }
        lVar9 = lVar9 + 1;
        piVar6 = *(int **)(param_2 + 0x68);
        lVar8 = lVar8 + 0x30;
      } while (lVar9 < *piVar6);
    }
  }
  return 0;
}


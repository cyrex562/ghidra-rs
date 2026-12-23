
undefined8 FUN_140088ac0(longlong *param_1,longlong param_2)

{
  int *piVar1;
  longlong lVar2;
  byte *pbVar3;
  longlong *plVar4;
  byte bVar5;
  char *pcVar6;
  uint uVar7;
  int iVar8;
  int *piVar9;
  byte bVar10;
  short sVar11;
  undefined8 *puVar12;
  longlong *plVar13;
  int *piVar14;
  uint uVar15;
  int iVar16;
  byte *pbVar17;
  ulonglong uVar18;
  char cVar19;
  uint uVar20;
  int iVar21;
  longlong lVar22;
  longlong lVar23;
  longlong lVar24;
  longlong lVar25;
  bool bVar26;
  
  piVar1 = *(int **)(param_2 + 0x28);
  if (1 < *piVar1) {
    piVar9 = piVar1 + 0x1e;
    piVar14 = piVar1 + 2;
    puVar12 = (undefined8 *)(param_2 + 0x30);
    lVar23 = 0;
    do {
      if ((*(longlong *)(piVar14 + 8) != 0) && (lVar2 = *(longlong *)(piVar9 + 8), lVar2 != 0)) {
        bVar10 = *(byte *)(piVar9 + 0xf);
        uVar7 = (bVar10 & 0x20) >> 5;
        if ((bVar10 & 4) != 0) {
          if ((*(longlong *)(piVar9 + 0x12) != 0) || (*(longlong *)(piVar9 + 0x14) != 0))
          goto LAB_140088f38;
          sVar11 = *(short *)(lVar2 + 0x36);
          if (0 < sVar11) {
            lVar25 = 0;
            do {
              if ((*(byte *)(*(longlong *)(lVar2 + 8) + 0x12 + lVar25 * 0x18) & 2) == 0) {
                pbVar3 = *(byte **)(*(longlong *)(lVar2 + 8) + lVar25 * 0x18);
                lVar22 = 0;
                do {
                  if (pbVar3 == (byte *)0x0) {
                    cVar19 = '\0';
                  }
                  else {
                    bVar5 = *pbVar3;
                    cVar19 = '\0';
                    if (bVar5 != 0) {
                      pbVar17 = pbVar3;
                      do {
                        pbVar17 = pbVar17 + 1;
                        cVar19 = cVar19 + (&DAT_1400fd2b0)[bVar5];
                        bVar5 = *pbVar17;
                      } while (bVar5 != 0);
                    }
                  }
                  uVar20 = (uint)*(short *)(*(longlong *)(piVar1 + lVar22 * 0x1c + 10) + 0x36);
                  if (0 < (int)uVar20) {
                    plVar4 = *(longlong **)(*(longlong *)(piVar1 + lVar22 * 0x1c + 10) + 8);
                    uVar18 = 0;
                    plVar13 = plVar4;
                    do {
                      if (*(char *)((longlong)plVar13 + 0xe) == cVar19) {
                        lVar24 = 0;
                        do {
                          bVar5 = *(byte *)(*plVar13 + lVar24);
                          if (bVar5 == pbVar3[lVar24]) {
                            if ((ulonglong)bVar5 == 0) {
                              if ((*(byte *)((longlong)plVar4 + uVar18 * 0x18 + 0x12) & 2) != 0)
                              goto LAB_140088be0;
                              FUN_140089b80(param_1,(longlong)piVar1,(int)lVar22,(int)uVar18,
                                            (int)lVar23 + 1,(int)lVar25,uVar7,puVar12);
                              sVar11 = *(short *)(lVar2 + 0x36);
                              goto LAB_140088ba8;
                            }
                          }
                          else if ((&DAT_1400fd2b0)[bVar5] != (&DAT_1400fd2b0)[pbVar3[lVar24]])
                          break;
                          lVar24 = lVar24 + 1;
                        } while( true );
                      }
                      plVar13 = plVar13 + 3;
                      uVar15 = (int)uVar18 + 1;
                      uVar18 = (ulonglong)uVar15;
                    } while (uVar15 != uVar20);
                  }
LAB_140088be0:
                  bVar26 = lVar22 != lVar23;
                  lVar22 = lVar22 + 1;
                } while (bVar26);
              }
LAB_140088ba8:
              lVar25 = lVar25 + 1;
            } while (lVar25 < sVar11);
          }
        }
        pcVar6 = *(char **)(piVar9 + 0x12);
        if (pcVar6 != (char *)0x0) {
          if (*(longlong *)(piVar9 + 0x14) != 0) {
            FUN_1400117e0(param_1);
            return 1;
          }
          if ((bVar10 & 0x20) != 0) {
            FUN_140089db0(pcVar6,piVar9[0x11]);
            pcVar6 = *(char **)(piVar9 + 0x12);
          }
          pcVar6 = FUN_140068ef0(param_1,(char *)*puVar12,pcVar6);
          *puVar12 = pcVar6;
          piVar9[0x12] = 0;
          piVar9[0x13] = 0;
        }
        plVar4 = *(longlong **)(piVar9 + 0x14);
        if ((plVar4 != (longlong *)0x0) && (0 < (int)plVar4[1])) {
          lVar25 = 0;
LAB_140088dbb:
          pbVar3 = *(byte **)(*plVar4 + lVar25 * 0x10);
          if ((pbVar3 == (byte *)0x0) || (bVar10 = *pbVar3, bVar10 == 0)) {
            cVar19 = '\0';
          }
          else {
            cVar19 = '\0';
            pbVar17 = pbVar3;
            do {
              pbVar17 = pbVar17 + 1;
              cVar19 = cVar19 + (&DAT_1400fd2b0)[bVar10];
              bVar10 = *pbVar17;
            } while (bVar10 != 0);
          }
          if (0 < *(short *)(lVar2 + 0x36)) {
            plVar13 = *(longlong **)(lVar2 + 8);
            iVar8 = 0;
            do {
              if (*(char *)((longlong)plVar13 + 0xe) == cVar19) {
                lVar22 = 0;
                do {
                  bVar10 = *(byte *)(*plVar13 + lVar22);
                  if (bVar10 == pbVar3[lVar22]) {
                    if ((ulonglong)bVar10 == 0) {
                      lVar22 = 0;
                      do {
                        if (pbVar3 == (byte *)0x0) {
                          cVar19 = '\0';
                        }
                        else {
                          bVar10 = *pbVar3;
                          if (bVar10 == 0) {
                            cVar19 = '\0';
                          }
                          else {
                            cVar19 = '\0';
                            pbVar17 = pbVar3;
                            do {
                              pbVar17 = pbVar17 + 1;
                              cVar19 = cVar19 + (&DAT_1400fd2b0)[bVar10];
                              bVar10 = *pbVar17;
                            } while (bVar10 != 0);
                          }
                        }
                        iVar21 = (int)*(short *)(*(longlong *)(piVar1 + lVar22 * 0x1c + 10) + 0x36);
                        if (0 < iVar21) {
                          plVar13 = *(longlong **)(*(longlong *)(piVar1 + lVar22 * 0x1c + 10) + 8);
                          iVar16 = 0;
                          do {
                            if (*(char *)((longlong)plVar13 + 0xe) == cVar19) {
                              lVar24 = 0;
                              do {
                                bVar10 = *(byte *)(*plVar13 + lVar24);
                                if (bVar10 == pbVar3[lVar24]) {
                                  if ((ulonglong)bVar10 == 0) {
                                    FUN_140089b80(param_1,(longlong)piVar1,(int)lVar22,iVar16,
                                                  (int)lVar23 + 1,iVar8,uVar7,puVar12);
                                    lVar25 = lVar25 + 1;
                                    if (lVar25 < (int)plVar4[1]) goto LAB_140088dbb;
                                    goto LAB_140088b10;
                                  }
                                }
                                else if ((&DAT_1400fd2b0)[bVar10] !=
                                         (&DAT_1400fd2b0)[pbVar3[lVar24]]) break;
                                lVar24 = lVar24 + 1;
                              } while( true );
                            }
                            plVar13 = plVar13 + 3;
                            iVar16 = iVar16 + 1;
                          } while (iVar16 != iVar21);
                        }
                        bVar26 = lVar22 != lVar23;
                        lVar22 = lVar22 + 1;
                      } while (bVar26);
                      goto LAB_140088f38;
                    }
                  }
                  else if ((&DAT_1400fd2b0)[bVar10] != (&DAT_1400fd2b0)[pbVar3[lVar22]]) break;
                  lVar22 = lVar22 + 1;
                } while( true );
              }
              plVar13 = plVar13 + 3;
              iVar8 = iVar8 + 1;
            } while (iVar8 != *(short *)(lVar2 + 0x36));
          }
LAB_140088f38:
          FUN_1400117e0(param_1);
          return 1;
        }
      }
LAB_140088b10:
      lVar23 = lVar23 + 1;
      piVar9 = piVar9 + 0x1c;
      piVar14 = piVar14 + 0x1c;
    } while (lVar23 < (longlong)*piVar1 + -1);
  }
  return 0;
}


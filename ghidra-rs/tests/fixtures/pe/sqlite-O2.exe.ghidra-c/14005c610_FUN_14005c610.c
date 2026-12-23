
void FUN_14005c610(ulonglong *param_1,uint *param_2,int param_3,int param_4,int param_5)

{
  longlong lVar1;
  byte bVar2;
  byte bVar3;
  ushort uVar4;
  uint uVar5;
  ulonglong uVar6;
  char *pcVar7;
  char cVar8;
  uint uVar9;
  longlong *plVar10;
  longlong lVar11;
  char *pcVar12;
  longlong lVar13;
  ulonglong uVar14;
  longlong lVar15;
  
  uVar6 = param_1[0x27];
  if (uVar6 != 0) {
    if ((*(uint *)(uVar6 + 0x30) & 4) == 0) {
      *(uint *)(uVar6 + 0x30) = *(uint *)(uVar6 + 0x30) | 4;
      if (param_2 == (uint *)0x0) {
        uVar14 = (longlong)*(short *)(uVar6 + 0x36) - 1;
        lVar15 = *(longlong *)(uVar6 + 8);
        lVar11 = lVar15 + uVar14 * 0x18;
        uVar4 = *(ushort *)(lVar15 + 0x12 + uVar14 * 0x18);
        *(ushort *)(lVar15 + 0x12 + uVar14 * 0x18) = uVar4 | 1;
        if ((uVar4 & 0x60) != 0) {
          FUN_1400117e0((longlong *)param_1);
        }
        goto LAB_14005c886;
      }
      uVar5 = *param_2;
      if (0 < (longlong)(int)uVar5) {
        uVar14 = 0xffffffff;
        lVar15 = 0;
        lVar11 = 0;
LAB_14005c6bd:
        for (pcVar7 = *(char **)(param_2 + lVar15 * 8 + 2); pcVar7 != (char *)0x0;
            pcVar7 = *(char **)(pcVar7 + 0x10)) {
          if ((pcVar7[5] & 0x10U) == 0) goto LAB_14005c6e1;
        }
        pcVar7 = (char *)0x0;
LAB_14005c6e1:
        cVar8 = *pcVar7;
        pcVar12 = pcVar7;
        if (cVar8 == 't') {
LAB_14005c6fa:
          *pcVar12 = ';';
          cVar8 = *pcVar7;
LAB_14005c700:
          if (cVar8 == ';') {
            uVar9 = (uint)*(short *)(uVar6 + 0x36);
            if (0 < (int)uVar9) {
              uVar14 = 0;
LAB_14005c723:
              lVar1 = *(longlong *)(uVar6 + 8) + uVar14 * 0x18;
              lVar13 = 0;
              do {
                bVar2 = *(byte *)(*(longlong *)(pcVar7 + 8) + lVar13);
                bVar3 = *(byte *)(*(longlong *)(*(longlong *)(uVar6 + 8) + uVar14 * 0x18) + lVar13);
                if (bVar2 == bVar3) {
                  if ((ulonglong)bVar2 == 0) {
                    uVar4 = *(ushort *)(lVar1 + 0x12);
                    *(ushort *)(lVar1 + 0x12) = uVar4 | 1;
                    if ((uVar4 & 0x60) != 0) {
                      FUN_1400117e0((longlong *)param_1);
                    }
                    lVar11 = lVar1;
                    goto LAB_14005c6b0;
                  }
                }
                else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[bVar3]) goto LAB_14005c770;
                lVar13 = lVar13 + 1;
              } while( true );
            }
            uVar14 = 0;
          }
        }
        else {
          if (cVar8 != 'p') goto LAB_14005c700;
          pcVar12 = *(char **)(pcVar7 + 0x10);
          if (*pcVar12 == 't') goto LAB_14005c6fa;
        }
        goto LAB_14005c6b0;
      }
      goto LAB_14005c900;
    }
    FUN_1400117e0((longlong *)param_1);
  }
  goto joined_r0x00014005c917;
LAB_14005c770:
  uVar14 = uVar14 + 1;
  if (uVar14 == (longlong)(int)uVar9) goto code_r0x00014005c779;
  goto LAB_14005c723;
code_r0x00014005c779:
  uVar14 = (ulonglong)uVar9;
LAB_14005c6b0:
  lVar15 = lVar15 + 1;
  if (lVar15 == (int)uVar5) goto LAB_14005c7f9;
  goto LAB_14005c6bd;
LAB_14005c7f9:
  if (uVar5 == 1) {
LAB_14005c886:
    if (((lVar11 != 0) && (param_5 != 1)) && ((*(uint *)(lVar11 + 8) & 0xf0) == 0x40)) {
      if ((param_2 != (uint *)0x0) && (1 < *(byte *)((longlong)param_1 + 0x10c))) {
        for (lVar11 = *(longlong *)(param_2 + 2); lVar11 != 0; lVar11 = *(longlong *)(lVar11 + 0x10)
            ) {
          if ((*(byte *)(lVar11 + 5) & 0x10) == 0) goto LAB_14005c8d1;
        }
        lVar11 = 0;
LAB_14005c8d1:
        plVar10 = (longlong *)param_1[0x31];
        if (plVar10 != (longlong *)0x0) {
          do {
            if (*plVar10 == lVar11) {
              *plVar10 = uVar6 + 0x34;
              break;
            }
            plVar10 = (longlong *)plVar10[3];
          } while (plVar10 != (longlong *)0x0);
        }
      }
      *(uint *)(uVar6 + 0x30) = *(uint *)(uVar6 + 0x30) | param_4 << 3;
      *(short *)(uVar6 + 0x34) = (short)uVar14;
      *(char *)(uVar6 + 0x3e) = (char)param_3;
      if (param_2 == (uint *)0x0) {
        return;
      }
      *(char *)((longlong)param_1 + 0x10a) = (char)param_2[6];
      if (0 < (longlong)(int)*param_2) {
        lVar11 = 0;
        do {
          if ((*(byte *)((longlong)param_2 + lVar11 + 0x1c) & 0x20) != 0) {
            FUN_1400117e0((longlong *)param_1);
            break;
          }
          lVar11 = lVar11 + 0x20;
        } while ((longlong)(int)*param_2 * 0x20 != lVar11);
      }
      goto LAB_14005c7db;
    }
  }
LAB_14005c900:
  if (param_4 == 0) {
    FUN_14005c9f0(param_1,(undefined8 *)0x0,(undefined8 *)0x0,(int *)0x0,param_2,param_3,0,
                  (char *)0x0,param_5,0,2);
    return;
  }
  FUN_1400117e0((longlong *)param_1);
joined_r0x00014005c917:
  if (param_2 == (uint *)0x0) {
    return;
  }
LAB_14005c7db:
  FUN_140055d40(*param_1,(int *)param_2);
  return;
}


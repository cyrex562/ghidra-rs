
undefined8 FUN_1400808a0(longlong *param_1,byte *param_2,longlong param_3,longlong param_4)

{
  byte bVar1;
  byte bVar2;
  int iVar3;
  longlong *plVar4;
  undefined8 uVar5;
  char *pcVar6;
  char cVar7;
  longlong lVar8;
  longlong lVar9;
  ulonglong uVar10;
  char *pcVar11;
  
  lVar8 = *param_1;
  if (((uint)*(ulonglong *)(lVar8 + 0x30) & 0x10000001) == 1) {
    return 0;
  }
  if ((*(byte *)(lVar8 + 200) & 2) != 0) {
    return 0;
  }
  if (DAT_14011ca31 == '\0') {
    return 0;
  }
  if (*(char *)(lVar8 + 0xc5) != '\0') {
    plVar4 = *(longlong **)(lVar8 + 0xd0);
    lVar8 = *plVar4;
    if (param_3 == 0) {
      if (lVar8 == 0) {
LAB_140080a41:
        if (plVar4[1] != 0) {
          lVar8 = 0;
          do {
            bVar1 = param_2[lVar8];
            bVar2 = *(byte *)(plVar4[1] + lVar8);
            if (bVar1 == bVar2) {
              if ((ulonglong)bVar1 == 0) goto code_r0x000140080a83;
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) break;
            lVar8 = lVar8 + 1;
          } while( true );
        }
      }
    }
    else if (lVar8 != 0) {
      lVar9 = 0;
      do {
        bVar1 = *(byte *)(param_3 + lVar9);
        if (bVar1 == *(byte *)(lVar8 + lVar9)) {
          if ((ulonglong)bVar1 == 0) goto LAB_140080a41;
        }
        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(lVar8 + lVar9)]) break;
        lVar9 = lVar9 + 1;
      } while( true );
    }
    goto LAB_140080a9d;
  }
  if (*(char *)((longlong)param_1 + 0x1e) == '\0') {
    bVar1 = *param_2;
    cVar7 = '\0';
    if ((ulonglong)bVar1 == 0) {
      pcVar11 = "sqlite_";
    }
    else {
      if ((bVar1 & 0xdf) == 0x53) {
        bVar1 = param_2[1];
        if ((ulonglong)bVar1 == 0) {
          pcVar11 = "qlite_";
          goto LAB_140080b3b;
        }
        if ((bVar1 & 0xdf) == 0x51) {
          bVar1 = param_2[2];
          if ((ulonglong)bVar1 == 0) {
            pcVar11 = "lite_";
            goto LAB_140080b3b;
          }
          if ((bVar1 & 0xdf) == 0x4c) {
            bVar1 = param_2[3];
            if ((ulonglong)bVar1 == 0) {
              pcVar11 = "ite_";
              goto LAB_140080b3b;
            }
            if ((bVar1 & 0xdf) == 0x49) {
              bVar1 = param_2[4];
              if ((ulonglong)bVar1 == 0) {
                pcVar11 = "te_";
                goto LAB_140080b3b;
              }
              if ((bVar1 & 0xdf) == 0x54) {
                bVar1 = param_2[5];
                if ((ulonglong)bVar1 == 0) {
                  pcVar11 = "e_";
                  goto LAB_140080b3b;
                }
                if ((bVar1 & 0xdf) == 0x45) {
                  uVar10 = (ulonglong)param_2[6];
                  if (uVar10 == 0) {
                    pcVar11 = "_";
                    goto LAB_140080b3b;
                  }
                  if (uVar10 == 0x5f) goto LAB_140080b50;
                  pcVar6 = &DAT_1400fd2b0 + uVar10;
                  pcVar11 = "_";
                }
                else {
                  pcVar6 = &DAT_1400fd2b0 + bVar1;
                  pcVar11 = "e_";
                }
              }
              else {
                pcVar6 = &DAT_1400fd2b0 + bVar1;
                pcVar11 = "te_";
              }
            }
            else {
              pcVar6 = &DAT_1400fd2b0 + bVar1;
              pcVar11 = "ite_";
            }
          }
          else {
            pcVar6 = &DAT_1400fd2b0 + bVar1;
            pcVar11 = "lite_";
          }
        }
        else {
          pcVar6 = &DAT_1400fd2b0 + bVar1;
          pcVar11 = "qlite_";
        }
      }
      else {
        pcVar6 = &DAT_1400fd2b0 + bVar1;
        pcVar11 = "sqlite_";
      }
      cVar7 = *pcVar6;
    }
LAB_140080b3b:
    if (cVar7 == (&DAT_1400fd2b0)[(byte)*pcVar11]) goto LAB_140080b50;
  }
  if ((*(ulonglong *)(lVar8 + 0x30) & 0x10000000) == 0) {
    return 0;
  }
  if (*(longlong *)(lVar8 + 0x238) != 0) {
    return 0;
  }
  if (*(int *)(lVar8 + 0xe4) != 0) {
    return 0;
  }
  if ((0 < *(int *)(lVar8 + 0x21c)) && (*(longlong *)(lVar8 + 0x240) == 0)) {
    return 0;
  }
  pcVar11 = strrchr((char *)param_2,0x5f);
  if (pcVar11 == (char *)0x0) {
    return 0;
  }
  *pcVar11 = '\0';
  plVar4 = (longlong *)FUN_14001a970(lVar8,param_2,0);
  *pcVar11 = '_';
  if ((plVar4 == (longlong *)0x0) || (*(char *)((longlong)plVar4 + 0x3f) != '\x01')) {
    return 0;
  }
  uVar5 = FUN_1400810a0(lVar8,plVar4,(longlong)param_2);
  if ((int)uVar5 == 0) {
    return 0;
  }
LAB_140080b50:
  FUN_1400117e0(param_1);
  return 1;
code_r0x000140080a83:
  iVar3 = FUN_140006390(param_4,plVar4[2]);
  if (iVar3 == 0) {
    return 0;
  }
LAB_140080a9d:
  FUN_1400117e0(param_1);
  return 1;
}


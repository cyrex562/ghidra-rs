
undefined8
FUN_1400be2e0(ulonglong *param_1,longlong *param_2,longlong param_3,uint param_4,int param_5)

{
  byte bVar1;
  ulonglong uVar2;
  int *piVar3;
  longlong lVar4;
  char cVar5;
  bool bVar6;
  byte bVar7;
  bool bVar8;
  ushort uVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  undefined8 *puVar14;
  undefined7 extraout_var;
  longlong lVar15;
  longlong lVar16;
  longlong lVar17;
  undefined7 extraout_var_00;
  undefined8 uVar18;
  undefined7 extraout_var_01;
  int iVar19;
  longlong *plVar20;
  undefined1 *puVar21;
  ulonglong uVar22;
  undefined1 uVar23;
  byte *pbVar24;
  byte *pbVar25;
  undefined2 uVar26;
  longlong lVar27;
  ushort uVar28;
  int local_78;
  undefined4 local_74;
  uint local_70;
  int local_5c;
  longlong local_58;
  int local_50;
  int local_4c;
  
  if (param_3 == 0) {
    return 0;
  }
  if (param_1[0x2f] != 0) {
    return 0;
  }
  if (*(longlong *)(param_3 + 0x68) != 0) {
    return 0;
  }
  uVar2 = *param_1;
  if (*(char *)((longlong)param_1 + 199) == '\0') {
    lVar27 = *(longlong *)(*(longlong *)(uVar2 + 0x20) + 0x38);
    lVar17 = param_2[0xb];
    plVar20 = *(longlong **)(lVar27 + 0x40);
    if (plVar20 != (longlong *)0x0) {
      lVar4 = param_2[0xc];
LAB_1400be3b2:
      lVar15 = plVar20[2];
      if ((*(longlong *)(lVar15 + 0x30) == lVar4) && (*(longlong *)(lVar15 + 8) != 0)) {
        lVar16 = 0;
        do {
          bVar7 = *(byte *)(*(longlong *)(lVar15 + 8) + lVar16);
          if (bVar7 == *(byte *)(*param_2 + lVar16)) {
            if ((ulonglong)bVar7 == 0) goto code_r0x0001400be423;
          }
          else if ((&DAT_1400fd2b0)[bVar7] != (&DAT_1400fd2b0)[*(byte *)(*param_2 + lVar16)]) break;
          lVar16 = lVar16 + 1;
        } while( true );
      }
      goto LAB_1400be3bc;
    }
LAB_1400be435:
    if (lVar17 != 0) {
      return 0;
    }
  }
  if (*(char *)((longlong)param_2 + 0x3f) == '\x01') {
    return 0;
  }
  if (param_4 == 0xb) {
    if ((*(short *)((longlong)param_2 + 0x34) < 0) || (*(byte *)((longlong)param_2 + 0x3e) == 0xb))
    {
      param_4 = 2;
    }
    else {
      param_4 = (uint)*(byte *)((longlong)param_2 + 0x3e);
    }
  }
  piVar3 = *(int **)(param_3 + 0x28);
  if (*piVar3 != 1) {
    return 0;
  }
  if (*(longlong *)(piVar3 + 0xc) != 0) {
    return 0;
  }
  if (*(longlong *)(param_3 + 0x30) != 0) {
    return 0;
  }
  if (*(longlong *)(param_3 + 0x48) != 0) {
    return 0;
  }
  if (*(longlong *)(param_3 + 0x38) != 0) {
    return 0;
  }
  if (*(longlong *)(param_3 + 0x60) != 0) {
    return 0;
  }
  if (*(longlong *)(param_3 + 0x50) != 0) {
    return 0;
  }
  if (((*(byte *)(param_3 + 4) & 1) == 0) && (**(int **)(param_3 + 0x20) == 1)) {
    if (**(char **)(*(int **)(param_3 + 0x20) + 2) != -0x4d) {
      return 0;
    }
    puVar14 = (undefined8 *)FUN_1400885f0((longlong *)param_1,0,(longlong *)(piVar3 + 2));
    if ((puVar14 != (undefined8 *)0x0) &&
       ((*(int *)(puVar14 + 5) != (int)param_2[5] || (puVar14[0xc] != param_2[0xc])))) {
      if ((-1 < (char)((byte)*(uint *)(puVar14 + 6) ^ (byte)*(uint *)(param_2 + 6))) &&
         (((*(char *)((longlong)puVar14 + 0x3f) == '\0' &&
           (*(short *)((longlong)param_2 + 0x36) == *(short *)((longlong)puVar14 + 0x36))) &&
          (*(short *)((longlong)param_2 + 0x34) == *(short *)((longlong)puVar14 + 0x34))))) {
        if (((*(uint *)(param_2 + 6) & 0x10000) != 0) && ((*(uint *)(puVar14 + 6) & 0x10000) == 0))
        {
          return 0;
        }
        if (0 < *(short *)((longlong)param_2 + 0x36)) {
          lVar27 = 0;
          local_58 = 0;
          do {
            lVar17 = param_2[1];
            lVar4 = puVar14[1];
            uVar9 = *(ushort *)(lVar17 + 0x12 + lVar27) & 0x60;
            if (uVar9 != (*(ushort *)(lVar4 + 0x12 + lVar27) & 0x60)) {
              return 0;
            }
            if (uVar9 != 0) {
              uVar9 = *(ushort *)(lVar4 + 0x10 + lVar27);
              if (((uVar9 == 0) || (*(char *)((longlong)puVar14 + 0x3f) != '\0')) ||
                 ((piVar3 = (int *)puVar14[10], piVar3 == (int *)0x0 || (*piVar3 < (int)(uint)uVar9)
                  ))) {
                pbVar24 = (byte *)0x0;
              }
              else {
                pbVar24 = *(byte **)(piVar3 + (ulonglong)uVar9 * 8 + -6);
              }
              uVar9 = *(ushort *)(lVar17 + 0x10 + lVar27);
              if ((((uVar9 == 0) || (*(char *)((longlong)param_2 + 0x3f) != '\0')) ||
                  (piVar3 = (int *)param_2[10], piVar3 == (int *)0x0)) ||
                 (*piVar3 < (int)(uint)uVar9)) {
                pbVar25 = (byte *)0x0;
              }
              else {
                pbVar25 = *(byte **)(piVar3 + (ulonglong)uVar9 * 8 + -6);
              }
              cVar5 = FUN_14007c680((longlong *)0x0,pbVar24,pbVar25,0xffffffff);
              if ((int)CONCAT71(extraout_var,cVar5) != 0) {
                return 0;
              }
            }
            if (*(char *)(lVar17 + 0xc + lVar27) != *(char *)(lVar4 + 0xc + lVar27)) {
              return 0;
            }
            lVar15 = FUN_14001b460((longlong *)(lVar27 + lVar17));
            lVar16 = FUN_14001b460((longlong *)(lVar4 + lVar27));
            iVar10 = FUN_140006390(lVar15,lVar16);
            if (iVar10 != 0) {
              return 0;
            }
            if (((*(byte *)(lVar17 + 8 + lVar27) & 0xf) != 0) &&
               ((*(byte *)(lVar4 + 8 + lVar27) & 0xf) == 0)) {
              return 0;
            }
            if ((lVar27 != 0) && ((*(ushort *)(lVar17 + 0x12 + lVar27) & 0x60) == 0)) {
              uVar9 = *(ushort *)(lVar17 + 0x10 + lVar27);
              if ((uVar9 == 0) ||
                 (((*(char *)((longlong)param_2 + 0x3f) != '\0' ||
                   (piVar3 = (int *)param_2[10], piVar3 == (int *)0x0)) ||
                  (*piVar3 < (int)(uint)uVar9)))) {
                lVar17 = 0;
              }
              else {
                lVar17 = *(longlong *)(piVar3 + (ulonglong)uVar9 * 8 + -6);
              }
              uVar9 = *(ushort *)(lVar4 + 0x10 + lVar27);
              if (((uVar9 == 0) || (*(char *)((longlong)puVar14 + 0x3f) != '\0')) ||
                 ((piVar3 = (int *)puVar14[10], piVar3 == (int *)0x0 || (*piVar3 < (int)(uint)uVar9)
                  ))) {
                if (lVar17 != 0) {
                  return 0;
                }
              }
              else {
                if ((lVar17 == 0) == (*(longlong *)(piVar3 + (ulonglong)uVar9 * 8 + -6) != 0)) {
                  return 0;
                }
                if ((lVar17 != 0) &&
                   (iVar10 = strcmp(*(char **)(lVar17 + 8),
                                    *(char **)(*(longlong *)(piVar3 + (ulonglong)uVar9 * 8 + -6) + 8
                                              )), iVar10 != 0)) {
                  return 0;
                }
              }
            }
            local_58 = local_58 + 1;
            lVar27 = lVar27 + 0x18;
          } while (local_58 < *(short *)((longlong)param_2 + 0x36));
        }
        lVar27 = param_2[2];
        if (lVar27 == 0) {
          bVar8 = false;
        }
        else {
          bVar8 = false;
          do {
            if (*(char *)(lVar27 + 0x62) != '\0') {
              bVar8 = true;
            }
            lVar17 = puVar14[2];
            while( true ) {
              if (lVar17 == 0) {
                return 0;
              }
              bVar6 = FUN_1400bf500(lVar27,lVar17);
              if ((int)CONCAT71(extraout_var_00,bVar6) != 0) break;
              lVar17 = *(longlong *)(lVar17 + 0x28);
            }
            if ((*(int *)(lVar17 + 0x58) == *(int *)(lVar27 + 0x58)) &&
               (puVar14[0xc] == param_2[0xc])) {
              if (DAT_14011cbb8 == (code *)0x0) {
                return 0;
              }
              iVar10 = (*DAT_14011cbb8)(0x19b);
              if (iVar10 == 0) {
                return 0;
              }
            }
            lVar27 = *(longlong *)(lVar27 + 0x28);
          } while (lVar27 != 0);
        }
        if (((int *)param_2[4] == (int *)0x0) ||
           (uVar18 = FUN_14007cd10((int *)puVar14[4],(int *)param_2[4],0xffffffff), (int)uVar18 == 0
           )) {
          uVar22 = *(ulonglong *)(uVar2 + 0x30);
          if ((uVar22 & 0x4000) == 0) {
            if ((uVar22 >> 0x20 & 1) != 0) {
              return 0;
            }
          }
          else {
            if ((uVar22 >> 0x20 & 1) != 0) {
              return 0;
            }
            if (param_2[9] != 0) {
              return 0;
            }
          }
          if (puVar14[0xc] == 0) {
            local_70 = 0xffff8000;
          }
          else {
            plVar20 = (longlong *)(*(longlong *)(uVar2 + 0x20) + 0x18);
            local_70 = 0xffffffff;
            do {
              local_70 = local_70 + 1;
              lVar27 = *plVar20;
              plVar20 = plVar20 + 4;
            } while (lVar27 != puVar14[0xc]);
          }
          plVar20 = (longlong *)FUN_140073ba0((longlong *)param_1);
          FUN_14007ec30((longlong *)param_1,local_70);
          iVar10 = *(int *)((longlong)param_1 + 0x34);
          *(int *)((longlong)param_1 + 0x34) = iVar10 + 2;
          iVar11 = FUN_1400bef80((longlong *)param_1,param_5,(longlong)param_2);
          if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
            local_5c = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = local_5c;
          }
          else {
            bVar7 = *(char *)((longlong)param_1 + 0x1f) - 1;
            *(byte *)((longlong)param_1 + 0x1f) = bVar7;
            local_5c = *(int *)((longlong)param_1 + (ulonglong)bVar7 * 4 + 200);
          }
          iVar12 = iVar10 + 1;
          FUN_1400534d0((longlong)plVar20,0x49,0,local_5c);
          if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
            local_4c = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = local_4c;
          }
          else {
            bVar7 = *(char *)((longlong)param_1 + 0x1f) - 1;
            *(byte *)((longlong)param_1 + 0x1f) = bVar7;
            local_4c = *(int *)((longlong)param_1 + (ulonglong)bVar7 * 4 + 200);
          }
          FUN_1400741f0(param_1,iVar12,param_5,param_2,0x65);
          local_78 = 0;
          if (((*(byte *)(uVar2 + 0x2c) & 4) == 0) &&
             ((((*(short *)((longlong)param_2 + 0x34) < 0 && (param_2[2] != 0)) || (bVar8)) ||
              (param_4 - 3 < 0xfffffffe)))) {
            iVar13 = FUN_1400534d0((longlong)plVar20,0x26,iVar12,0);
            local_78 = FUN_140073c50((longlong)plVar20,0xb);
            if (*(char *)(*plVar20 + 99) == '\0') {
              iVar19 = (int)plVar20[0x13] + -1;
              if (-1 < iVar13) {
                iVar19 = iVar13;
              }
              puVar21 = (undefined1 *)((longlong)iVar19 * 0x18 + plVar20[0x12]);
            }
            else {
              puVar21 = &DAT_14011eb68;
            }
            *(int *)(puVar21 + 8) = (int)plVar20[0x13];
          }
          if ((*(byte *)(puVar14 + 6) & 0x80) == 0) {
            FUN_1400741f0(param_1,iVar10,local_70,puVar14,100);
            local_50 = FUN_1400534d0((longlong)plVar20,0x26,iVar10,0);
            if (*(short *)((longlong)param_2 + 0x34) < 0) {
              if ((param_2[2] == 0) && ((*(byte *)(uVar2 + 0x2c) & 8) == 0)) {
                uVar23 = 0x7d;
                iVar11 = iVar12;
              }
              else {
                uVar23 = 0x85;
                iVar11 = iVar10;
              }
              local_74 = FUN_1400534d0((longlong)plVar20,uVar23,iVar11,local_4c);
            }
            else {
              local_74 = FUN_1400534d0((longlong)plVar20,0x85,iVar10,local_4c);
              if ((*(byte *)(uVar2 + 0x2c) & 4) == 0) {
                iVar13 = FUN_140053550((longlong)plVar20,0x21,iVar12,0,local_4c);
                FUN_1400bdd00((longlong *)param_1,param_4,(longlong)param_2);
                if (*(char *)(*plVar20 + 99) == '\0') {
                  iVar19 = (int)plVar20[0x13] + -1;
                  if (-1 < iVar13) {
                    iVar19 = iVar13;
                  }
                  puVar21 = (undefined1 *)((longlong)iVar19 * 0x18 + plVar20[0x12]);
                }
                else {
                  puVar21 = &DAT_14011eb68;
                }
                *(int *)(puVar21 + 8) = (int)plVar20[0x13];
              }
              FUN_1400bf480((longlong)param_1,iVar11,local_4c);
            }
            uVar26 = 0xa9;
            if ((*(byte *)(uVar2 + 0x2c) & 4) != 0) {
              FUN_140073be0((longlong)plVar20,0x87,iVar12);
              uVar26 = 0x98;
            }
            FUN_140053550((longlong)plVar20,0x7f,iVar12,iVar10,local_4c);
            FUN_140053550((longlong)plVar20,0x7e,iVar12,local_5c,local_4c);
            if ((*(byte *)(uVar2 + 0x2c) & 4) == 0) {
              FUN_140011cb0(plVar20,-1,param_2,0xfffffffa);
            }
            if (0 < (longlong)(int)plVar20[0x13]) {
              *(undefined2 *)(plVar20[0x12] + -0x16 + (longlong)(int)plVar20[0x13] * 0x18) = uVar26;
            }
            FUN_1400534d0((longlong)plVar20,5,iVar10,local_74);
            FUN_1400534d0((longlong)plVar20,0x78,iVar10,0);
            FUN_1400534d0((longlong)plVar20,0x78,iVar12,0);
          }
          else {
            FUN_140074560((longlong *)param_1,param_5,(int)param_2[5],'\x01',*param_2);
            local_50 = 0;
            FUN_140074560((longlong *)param_1,local_70,*(int *)(puVar14 + 5),'\0',*puVar14);
          }
          for (lVar27 = param_2[2]; lVar27 != 0; lVar27 = *(longlong *)(lVar27 + 0x28)) {
            for (lVar17 = puVar14[2]; lVar17 != 0; lVar17 = *(longlong *)(lVar17 + 0x28)) {
              bVar8 = FUN_1400bf500(lVar27,lVar17);
              if ((int)CONCAT71(extraout_var_01,bVar8) != 0) goto LAB_1400bec82;
            }
            lVar17 = 0;
LAB_1400bec82:
            FUN_140053550((longlong)plVar20,100,iVar10,*(undefined4 *)(lVar17 + 0x58),local_70);
            FUN_140074590(param_1,lVar17);
            FUN_140053550((longlong)plVar20,0x65,iVar12,*(undefined4 *)(lVar27 + 0x58),param_5);
            FUN_140074590(param_1,lVar27);
            if (0 < (longlong)(int)plVar20[0x13]) {
              *(undefined2 *)(plVar20[0x12] + -0x16 + (longlong)(int)plVar20[0x13] * 0x18) = 1;
            }
            iVar11 = FUN_1400534d0((longlong)plVar20,0x26,iVar10,0);
            if ((*(byte *)(uVar2 + 0x2c) & 4) == 0) {
              uVar28 = 8;
              if ((*(byte *)(puVar14 + 6) & 0x80) != 0) {
                uVar28 = (*(uint *)(lVar27 + 100) & 3) == 2 | 8;
              }
LAB_1400bedc6:
              FUN_140053550((longlong)plVar20,0x84,iVar10,local_5c,1);
            }
            else {
              uVar9 = *(ushort *)(lVar17 + 0x60);
              if (uVar9 != 0) {
                uVar22 = 0;
LAB_1400bed49:
                lVar4 = *(longlong *)(*(longlong *)(lVar17 + 0x40) + uVar22 * 8);
                if (lVar4 != 0) {
                  lVar15 = 0;
                  do {
                    bVar7 = "BINARY"[lVar15];
                    bVar1 = *(byte *)(lVar4 + lVar15);
                    if (bVar7 == bVar1) {
                      if ((ulonglong)bVar7 == 0) goto code_r0x0001400bed81;
                    }
                    else if ((&DAT_1400fd2b0)[bVar7] != (&DAT_1400fd2b0)[bVar1]) break;
                    lVar15 = lVar15 + 1;
                  } while( true );
                }
                goto LAB_1400bed8e;
              }
              uVar22 = 0;
LAB_1400bed8e:
              uVar28 = 8;
              if ((uint)uVar22 != (uint)uVar9) goto LAB_1400bedc6;
LAB_1400bed97:
              FUN_140073be0((longlong)plVar20,0x87,iVar12);
              FUN_1400534d0((longlong)plVar20,0x7f,iVar12,iVar10);
              uVar28 = 0x98;
            }
            FUN_1400534d0((longlong)plVar20,0x88,iVar12,local_5c);
            if (0 < (longlong)(int)plVar20[0x13]) {
              *(ushort *)(plVar20[0x12] + -0x16 + (longlong)(int)plVar20[0x13] * 0x18) = uVar28;
            }
            FUN_1400534d0((longlong)plVar20,5,iVar10,iVar11 + 1);
            puVar21 = &DAT_14011eb68;
            if (*(char *)(*plVar20 + 99) == '\0') {
              iVar13 = (int)plVar20[0x13] + -1;
              if (-1 < iVar11) {
                iVar13 = iVar11;
              }
              puVar21 = (undefined1 *)((longlong)iVar13 * 0x18 + plVar20[0x12]);
            }
            *(int *)(puVar21 + 8) = (int)plVar20[0x13];
            FUN_1400534d0((longlong)plVar20,0x78,iVar10,0);
            FUN_1400534d0((longlong)plVar20,0x78,iVar12,0);
          }
          if (local_50 != 0) {
            if (*(char *)(*plVar20 + 99) == '\0') {
              iVar10 = (int)plVar20[0x13] + -1;
              if (-1 < local_50) {
                iVar10 = local_50;
              }
              puVar21 = (undefined1 *)((longlong)iVar10 * 0x18 + plVar20[0x12]);
            }
            else {
              puVar21 = &DAT_14011eb68;
            }
            *(int *)(puVar21 + 8) = (int)plVar20[0x13];
          }
          if (local_4c != 0) {
            bVar7 = *(byte *)((longlong)param_1 + 0x1f);
            if ((ulonglong)bVar7 < 8) {
              *(byte *)((longlong)param_1 + 0x1f) = bVar7 + 1;
              *(int *)((longlong)param_1 + (ulonglong)bVar7 * 4 + 200) = local_4c;
            }
          }
          if (local_5c != 0) {
            bVar7 = *(byte *)((longlong)param_1 + 0x1f);
            if ((ulonglong)bVar7 < 8) {
              *(byte *)((longlong)param_1 + 0x1f) = bVar7 + 1;
              *(int *)((longlong)param_1 + (ulonglong)bVar7 * 4 + 200) = local_5c;
            }
          }
          if (local_78 == 0) {
            return 1;
          }
          if (param_1[0x13] != 0) {
            FUN_1400b8300(param_1);
          }
          FUN_1400534d0((longlong)plVar20,0x45,0,0);
          if (*(char *)(*plVar20 + 99) == '\0') {
            iVar10 = (int)plVar20[0x13] + -1;
            if (-1 < local_78) {
              iVar10 = local_78;
            }
            puVar21 = (undefined1 *)((longlong)iVar10 * 0x18 + plVar20[0x12]);
          }
          else {
            puVar21 = &DAT_14011eb68;
          }
          *(int *)(puVar21 + 8) = (int)plVar20[0x13];
          FUN_1400534d0((longlong)plVar20,0x78,iVar12,0);
        }
      }
    }
  }
  return 0;
code_r0x0001400be423:
  if (lVar4 == lVar27) {
LAB_1400be3bc:
    if ((*(char *)(lVar15 + 0x10) != -0x6b) || (*(longlong *)(uVar2 + 0x238) != 0))
    goto LAB_1400be3a3;
    *(longlong *)(lVar15 + 8) = *param_2;
    *(longlong *)(lVar15 + 0x30) = lVar4;
  }
  *(longlong *)(lVar15 + 0x40) = lVar17;
  lVar17 = lVar15;
LAB_1400be3a3:
  plVar20 = (longlong *)*plVar20;
  if (plVar20 == (longlong *)0x0) goto LAB_1400be435;
  goto LAB_1400be3b2;
code_r0x0001400bed81:
  uVar22 = uVar22 + 1;
  if (uVar22 == (uint)uVar9) goto LAB_1400bed97;
  goto LAB_1400bed49;
}


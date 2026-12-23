
ulonglong FUN_140027670(longlong *param_1,int param_2)

{
  longlong lVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  undefined4 extraout_var;
  undefined4 extraout_var_00;
  undefined1 (*pauVar10) [16];
  undefined4 *puVar11;
  longlong *plVar12;
  undefined8 uVar13;
  uint uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  char *pcVar17;
  uint uVar18;
  int local_a8;
  uint local_a4;
  undefined4 *local_a0;
  longlong *local_98;
  longlong local_90;
  undefined4 *local_88;
  uint local_7c;
  char *local_78;
  undefined4 *local_70;
  int local_64;
  char *local_60;
  undefined1 (*local_58) [16];
  longlong local_50;
  uint local_48;
  uint local_44;
  
  lVar1 = *param_1;
  local_48 = 0;
  local_64 = 1;
  local_a4 = *(uint *)(param_1 + 0x18);
  uVar8 = (**(code **)(*(longlong *)param_1[10] + 0x30))((longlong *)param_1[10],&local_90);
  uVar14 = 0;
  if ((int)uVar8 == 0) {
    pcVar17 = (char *)param_1[0x22];
    uVar8 = FUN_140028890((longlong *)param_1[10],pcVar17,*(int *)(*param_1 + 8) + 1);
    if ((int)uVar8 == 0) {
      uVar14 = 0;
      uVar8 = 0;
      if (*pcVar17 != '\0') {
        uVar8 = (**(code **)(lVar1 + 0x38))(lVar1,pcVar17,0,&local_64);
      }
      if (((int)uVar8 == 0) && (local_64 != 0)) {
        param_1[0xc] = 0;
        local_50 = CONCAT71(local_50._1_7_,param_2 == 0);
        uVar14 = 0;
        while( true ) {
          uVar8 = FUN_1400281b0((longlong)param_1,param_2,local_90,&local_44,&local_48);
          uVar3 = local_48;
          if ((int)uVar8 != 0) break;
          uVar8 = (ulonglong)*(uint *)(param_1 + 0x17);
          if (local_44 == 0xffffffff) {
            uVar9 = local_90 - uVar8;
            uVar15 = param_1[0x18] + 8;
            if ((uVar9 | uVar15) >> 0x20 == 0) {
              local_44 = (uint)((uVar9 & 0xffffffff) / (uVar15 & 0xffffffff));
            }
            else {
              local_44 = (uint)((longlong)uVar9 / (longlong)uVar15);
            }
          }
          uVar9 = param_1[0xc];
          if ((local_44 == 0 && param_2 == 0) && (param_1[0xd] + uVar8 == uVar9)) {
            uVar15 = local_90 - uVar9;
            uVar16 = param_1[0x18] + 8;
            if ((uVar15 | uVar16) >> 0x20 == 0) {
              local_44 = (uint)((uVar15 & 0xffffffff) / (uVar16 & 0xffffffff));
            }
            else {
              local_44 = (uint)((longlong)uVar15 / (longlong)uVar16);
            }
          }
          uVar4 = local_44;
          if (uVar9 == uVar8) {
            uVar9 = (ulonglong)local_48;
            if ((*(longlong *)param_1[9] != 0) &&
               ((byte)(*(char *)((longlong)param_1 + 0x15) - 4U) < 0xfd)) {
              lVar1 = param_1[0x18];
              uVar8 = (**(code **)(*(longlong *)param_1[9] + 0x30))();
              if ((int)uVar8 != 0) goto LAB_1400276e4;
              uVar8 = (ulonglong)(int)lVar1;
              pcVar17 = (char *)(uVar8 * uVar9);
              if (local_60 != pcVar17) {
                if ((longlong)local_60 < (longlong)pcVar17) {
                  if ((longlong)(local_60 + uVar8) <= (longlong)pcVar17) {
                    local_58 = (undefined1 (*) [16])param_1[0x22];
                    FUN_1400d1de0(local_58,0,uVar8);
                    uVar8 = (**(code **)(*(longlong *)param_1[9] + 0x18))();
                    iVar6 = (int)uVar8;
                    goto joined_r0x0001400277e6;
                  }
                }
                else {
                  uVar8 = (**(code **)(*(longlong *)param_1[9] + 0x20))();
                  iVar6 = (int)uVar8;
joined_r0x0001400277e6:
                  if (iVar6 != 0) goto LAB_1400276e4;
                }
                *(uint *)(param_1 + 5) = uVar3;
              }
            }
            *(uint *)(param_1 + 4) = uVar3;
          }
          if (uVar4 != 0) {
            uVar3 = uVar14 + uVar4;
            uVar18 = 0;
            bVar2 = (byte)local_50;
            do {
              if ((bVar2 & 1) == 0) {
                *(int *)((longlong)param_1 + 0x84) = *(int *)((longlong)param_1 + 0x84) + 1;
                for (lVar1 = param_1[0xe]; lVar1 != 0; lVar1 = *(longlong *)(lVar1 + 0x40)) {
                  *(undefined4 *)(lVar1 + 0x18) = 1;
                }
                FUN_140028b40((undefined8 *)param_1[0x23],0);
              }
              uVar5 = FUN_140027e40((longlong)param_1,param_1 + 0xc,(uint *)0x0,1,0);
              uVar8 = CONCAT44(extraout_var,uVar5);
              if (uVar5 != 0) {
                if (uVar5 != 0x65) {
                  if (uVar5 == 0x20a) goto LAB_140027a1d;
                  goto LAB_140027a15;
                }
                param_1[0xc] = local_90;
                goto LAB_1400279f6;
              }
              uVar14 = uVar14 + 1;
              uVar18 = uVar18 + 1;
              bVar2 = 1;
            } while (uVar18 != uVar4);
            uVar14 = uVar3;
LAB_1400279f6:
            local_50 = CONCAT71(local_50._1_7_,1);
          }
        }
        if ((int)uVar8 == 0x65) goto LAB_140027a1d;
      }
      else {
LAB_140027a15:
        if ((int)uVar8 == 0) {
LAB_140027a1d:
          uVar8 = FUN_140021d10((longlong)param_1,&local_a4,0xffffffff);
          *(char *)((longlong)param_1 + 0x17) = (char)param_1[2];
          if ((int)uVar8 != 0) goto LAB_1400276ef;
          puVar11 = (undefined4 *)param_1[0x22];
          pcVar17 = (char *)(puVar11 + 1);
          uVar8 = FUN_140028890((longlong *)param_1[10],pcVar17,*(int *)(*param_1 + 8) + 1);
          if ((int)uVar8 != 0) goto LAB_1400276ef;
          if ((byte)(*(char *)((longlong)param_1 + 0x15) - 4U) < 0xfd) {
            lVar1 = *(longlong *)param_1[9];
            if (lVar1 != 0) {
              uVar8 = (**(code **)(lVar1 + 0x50))((longlong *)param_1[9],0x15);
              if (((int)uVar8 != 0xc) && ((int)uVar8 != 0)) goto LAB_1400276ef;
            }
            if ((*(char *)((longlong)param_1 + 0xb) == '\0') &&
               ((*(char *)((longlong)param_1 + 0xe) != '\0' &&
                (uVar8 = (**(code **)(*(longlong *)param_1[9] + 0x28))(), (int)uVar8 != 0))))
            goto LAB_1400276ef;
          }
          iVar6 = FUN_140026790(param_1,(uint)(*pcVar17 != '\0'),0);
          uVar8 = CONCAT44(extraout_var_00,iVar6);
          if (iVar6 != 0) goto LAB_1400276ef;
          if (*pcVar17 == '\0') {
            uVar8 = 0;
            goto LAB_1400276ef;
          }
          uVar8 = 0;
          if (local_64 == 0) goto LAB_1400276ef;
          *puVar11 = 0;
          local_50 = *param_1;
          uVar8 = (longlong)*(int *)(local_50 + 4) * 2;
          pauVar10 = (undefined1 (*) [16])FUN_140002c10(uVar8);
          if (pauVar10 == (undefined1 (*) [16])0x0) {
            uVar8 = 7;
            goto LAB_1400276ef;
          }
          FUN_1400d1de0(pauVar10,0,uVar8);
          lVar1 = local_50;
          local_58 = pauVar10;
          uVar3 = (**(code **)(local_50 + 0x28))(local_50,pcVar17,pauVar10,0x4001,0);
          if (uVar3 == 0) {
            local_88 = (undefined4 *)(longlong)*(int *)(lVar1 + 4);
            uVar3 = (**(code **)(*(longlong *)*local_58 + 0x30))(local_58,&local_60);
            if (uVar3 != 0) goto LAB_140027b55;
            iVar6 = *(int *)(lVar1 + 8);
            puVar11 = (undefined4 *)FUN_140002c10((longlong)(local_60 + (longlong)iVar6 + 7));
            if (puVar11 == (undefined4 *)0x0) {
              uVar8 = 7;
            }
            else {
              local_a0 = puVar11 + 1;
              *puVar11 = 0;
              local_78 = local_60;
              uVar3 = (**(code **)(*(longlong *)*local_58 + 0x10))();
              uVar8 = (ulonglong)uVar3;
              if (uVar3 == 0) {
                *(char *)((longlong)local_a0 + (longlong)local_60) = '\0';
                local_60[(longlong)local_a0 + 1] = '\0';
                local_70 = puVar11;
                if (0 < (longlong)local_60) {
                  plVar12 = (longlong *)(*local_58 + (longlong)local_88);
                  local_78 = (char *)((longlong)puVar11 + (longlong)local_78) + 6;
                  puVar11 = local_a0;
                  local_98 = plVar12;
                  do {
                    local_88 = puVar11;
                    uVar3 = (**(code **)(local_50 + 0x38))(local_50,puVar11,0,&local_a8);
                    uVar8 = (ulonglong)uVar3;
                    if (uVar3 != 0) goto LAB_140027d96;
                    if (local_a8 != 0) {
                      uVar3 = (**(code **)(local_50 + 0x28))(local_50,local_88,plVar12,0x4001,0);
                      if (uVar3 != 0) goto LAB_140027d88;
                      uVar13 = FUN_140028890(plVar12,local_78,iVar6 + 1);
                      local_7c = (uint)uVar13;
                      if (*plVar12 != 0) {
                        (**(code **)(*plVar12 + 8))(local_98);
                        *local_98 = 0;
                      }
                      if (local_7c != 0) {
                        uVar8 = (ulonglong)local_7c;
                        goto LAB_140027d96;
                      }
                      if ((*local_78 != '\0') && (iVar7 = strcmp(local_78,pcVar17), iVar7 == 0))
                      goto LAB_140027d96;
                    }
                    puVar11 = local_88;
                    uVar3 = FUN_1400d1d60((longlong)local_88);
                    puVar11 = (undefined4 *)
                              ((longlong)puVar11 + (ulonglong)(uVar3 & 0x3fffffff) + 1);
                  } while ((longlong)puVar11 - (longlong)local_a0 < (longlong)local_60);
                }
                pauVar10 = local_58;
                if (*(longlong *)*local_58 != 0) {
                  (**(code **)(*(longlong *)*local_58 + 8))(local_58);
                  *(undefined8 *)*pauVar10 = 0;
                }
                if (*(code **)(local_50 + 0x30) == (code *)0x0) {
                  uVar8 = 0;
                }
                else {
                  uVar3 = (**(code **)(local_50 + 0x30))(local_50,pcVar17,0);
LAB_140027d88:
                  uVar8 = (ulonglong)uVar3;
                }
LAB_140027d96:
                puVar11 = local_70;
              }
              if (DAT_14011ca28 != 0) {
                iVar6 = (*DAT_14011ca60)(puVar11);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(puVar11);
            }
          }
          else {
LAB_140027b55:
            uVar8 = (ulonglong)uVar3;
          }
          pauVar10 = local_58;
          if (*(longlong *)*local_58 != 0) {
            (**(code **)(*(longlong *)*local_58 + 8))(local_58);
            *(undefined8 *)*pauVar10 = 0;
          }
          if (DAT_14011ca28 != 0) {
            iVar6 = (*DAT_14011ca60)(pauVar10);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(pauVar10);
          goto LAB_1400276ef;
        }
      }
    }
  }
LAB_1400276e4:
  *(char *)((longlong)param_1 + 0x17) = (char)param_1[2];
LAB_1400276ef:
  if ((param_2 != 0) && (uVar14 != 0)) {
    uVar8 = uVar8 & 0xffffffff;
    FUN_140005f90(0x21b,(undefined1 (*) [16])"recovered %d pages from %s",(double)(ulonglong)uVar14,
                  param_1[0x1b]);
  }
  uVar9 = uVar8;
  uVar14 = 0x200;
  if ((char)param_1[2] == '\0') {
    uVar9 = uVar8 & 0xffffffff;
    uVar3 = (**(code **)(*(longlong *)param_1[9] + 0x60))();
    if ((uVar3 & 0x1000) == 0) {
      if (*(code **)(*(longlong *)param_1[9] + 0x58) == (code *)0x0) {
        uVar14 = 0x1000;
      }
      else {
        uVar4 = (**(code **)(*(longlong *)param_1[9] + 0x58))();
        uVar9 = uVar8 & 0xffffffff;
        uVar3 = 0x10000;
        if (uVar4 < 0x10000) {
          uVar3 = uVar4;
        }
        uVar14 = 0x200;
        if (0x1f < (int)uVar4) {
          uVar14 = uVar3;
        }
      }
    }
  }
  *(uint *)(param_1 + 0x17) = uVar14;
  return uVar9;
}


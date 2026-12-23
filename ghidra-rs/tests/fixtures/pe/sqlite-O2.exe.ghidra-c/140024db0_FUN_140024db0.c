
ulonglong FUN_140024db0(longlong param_1,undefined4 *param_2)

{
  char cVar1;
  byte bVar2;
  longlong lVar3;
  undefined4 *puVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined4 uVar13;
  undefined4 uVar14;
  undefined4 uVar15;
  bool bVar16;
  uint uVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  ulonglong uVar21;
  undefined8 uVar22;
  ulonglong uVar23;
  longlong lVar24;
  uint uVar25;
  int iVar26;
  uint *puVar27;
  longlong *plVar28;
  ulonglong uVar29;
  int iVar30;
  longlong lVar31;
  uint uVar32;
  longlong local_108;
  uint *local_100;
  ulonglong local_f8;
  longlong local_f0;
  ulonglong local_e8;
  ulonglong local_e0;
  longlong local_d8;
  ulonglong local_d0;
  uint local_c8;
  uint local_c4;
  undefined4 local_c0;
  uint local_bc;
  undefined8 local_b8;
  uint local_b0;
  uint local_ac;
  uint local_9c;
  uint local_98;
  uint local_94;
  longlong local_90;
  ulonglong local_88;
  ulonglong local_80;
  longlong local_78;
  longlong local_70;
  ulonglong local_68;
  ulonglong local_60;
  ulonglong local_58;
  uint *local_50;
  uint local_44;
  
  if (0 < *(int *)(param_1 + 0x28)) {
    local_70 = **(longlong **)(param_1 + 0x30);
    uVar23 = 0;
    if (local_70 == 0) goto LAB_140024dea;
LAB_140024e21:
    uVar22 = FUN_1400257e0(param_1,param_2);
    if ((int)uVar22 != 0) goto LAB_140024e34;
    goto LAB_140024fd0;
  }
LAB_140024dea:
  uVar21 = FUN_140025900(param_1,0,&local_70);
  uVar23 = uVar21 & 0xffffffff;
  if ((int)uVar21 != 0) {
    if ((int)uVar21 != 0x508) {
      return uVar23;
    }
    *(undefined1 *)(param_1 + 0x46) = 1;
    *(undefined1 *)(param_1 + 0x3f) = 2;
    *param_2 = 1;
  }
  if (local_70 != 0) goto LAB_140024e21;
LAB_140024e34:
  if ((*(char *)(param_1 + 0x46) == '\0') && ((*(byte *)(param_1 + 0x42) & 2) != 0)) {
    uVar23 = 0x108;
    if (*(char *)(param_1 + 0x3f) == '\0') {
      uVar17 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(*(longlong **)(param_1 + 8),0,1,6)
      ;
      if (uVar17 != 0) goto LAB_140024f8c;
      if (*(char *)(param_1 + 0x3f) == '\0') {
        (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(*(longlong **)(param_1 + 8),0,1,5);
      }
    }
LAB_140024fd9:
    uVar17 = (uint)uVar23;
    if (*(char *)(param_1 + 0x46) == '\0') {
      return uVar23;
    }
    if (uVar17 == 0) {
      uVar32 = 0;
      goto LAB_1400250ba;
    }
  }
  else {
    cVar1 = *(char *)(param_1 + 0x40);
    if ((cVar1 == '\0') &&
       ((*(char *)(param_1 + 0x3f) == '\0' &&
        (uVar17 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(), uVar17 != 0)))) {
LAB_140024f8c:
      uVar23 = (ulonglong)uVar17;
      goto LAB_140024fd9;
    }
    *(undefined1 *)(param_1 + 0x40) = 1;
    if ((*(int *)(param_1 + 0x28) < 1) ||
       (local_70 = **(longlong **)(param_1 + 0x30), local_70 == 0)) {
      bVar16 = false;
      uVar23 = FUN_140025900(param_1,0,&local_70);
      if ((int)uVar23 == 0) goto LAB_140024e97;
      uVar23 = uVar23 & 0xffffffff;
    }
    else {
LAB_140024e97:
      uVar22 = FUN_1400257e0(param_1,param_2);
      if ((int)uVar22 == 0) {
        bVar16 = true;
        uVar23 = 0;
      }
      else {
        bVar2 = *(byte *)(param_1 + 0x41);
        iVar18 = bVar2 + 1;
        if (*(char *)(param_1 + 0x3f) == '\0') {
          uVar17 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))
                             (*(longlong **)(param_1 + 8),iVar18);
          uVar23 = (ulonglong)uVar17;
          if (uVar17 == 0) goto LAB_140024ec4;
        }
        else {
LAB_140024ec4:
          *(undefined8 *)(param_1 + 0x68) = 0;
          *(undefined8 *)(param_1 + 0x70) = 0;
          *(undefined8 *)(param_1 + 0x58) = 0;
          *(undefined8 *)(param_1 + 0x60) = 0;
          *(undefined8 *)(param_1 + 0x48) = 0;
          *(undefined8 *)(param_1 + 0x50) = 0;
          uVar17 = (**(code **)(**(longlong **)(param_1 + 0x10) + 0x30))
                             (*(longlong **)(param_1 + 0x10),&local_f0);
          if (uVar17 == 0) {
            iVar20 = 0;
            iVar30 = 0;
            if (0x20 < local_f0) {
              uVar17 = (**(code **)(**(longlong **)(param_1 + 0x10) + 0x10))
                                 (*(longlong **)(param_1 + 0x10),&local_c8);
              uVar23 = (ulonglong)uVar17;
              if (uVar17 != 0) goto LAB_140024eec;
              if ((local_c8 >> 0x18 & 0xfe |
                  (local_c8 >> 0x10 & 0xff) << 8 | (local_c8 >> 8 & 0xff) << 0x10 | local_c8 << 0x18
                  ) == 0x377f0682) {
                local_60 = (ulonglong)(local_c0 * 0x1000000);
                local_58 = (ulonglong)local_c0._1_1_ * 0x10000;
                uVar32 = (int)local_58 + local_c0 * 0x1000000;
                uVar17 = (local_c0 >> 0x10 & 0xff) << 8;
                local_68 = (ulonglong)local_c0._3_1_;
                local_90 = CONCAT44(local_90._4_4_,uVar17);
                uVar17 = uVar32 + local_c0._3_1_ | uVar17;
                if (0xffff01fe < uVar17 - 0x10001 && (uVar17 & uVar17 - 1) == 0) {
                  uVar25 = local_c8 >> 0x18 & 1;
                  *(char *)(param_1 + 0x55) = (char)uVar25;
                  *(uint *)(param_1 + 0x38) = uVar17;
                  *(uint *)(param_1 + 0x88) =
                       local_bc >> 0x18 | (local_bc & 0xff0000) >> 8 | (local_bc & 0xff00) << 8 |
                       local_bc << 0x18;
                  *(undefined8 *)(param_1 + 0x68) = local_b8;
                  uVar25 = uVar25 ^ 1;
                  uVar23 = (ulonglong)uVar25;
                  puVar27 = &local_c8;
                  plVar28 = (longlong *)0x18;
                  lVar24 = 0;
                  FUN_140023e60(uVar25,puVar27,0x18,(int *)0x0,(int *)(param_1 + 0x60));
                  if ((*(uint *)(param_1 + 0x60) ==
                       (local_b0 >> 0x18 | (local_b0 & 0xff0000) >> 8 | (local_b0 & 0xff00) << 8 |
                       local_b0 << 0x18)) &&
                     (*(uint *)(param_1 + 100) ==
                      (local_ac >> 0x18 | (local_ac & 0xff0000) >> 8 | (local_ac & 0xff00) << 8 |
                      local_ac << 0x18))) {
                    if ((local_c4 >> 0x18 | (local_c4 & 0xff0000) >> 8 | (local_c4 & 0xff00) << 8 |
                        local_c4 << 0x18) == 0x2de218) {
                      local_88 = (ulonglong)uVar32;
                      uVar22 = FUN_1400020d0(uVar23,puVar27,plVar28,lVar24);
                      uVar23 = 7;
                      if ((int)uVar22 == 0) {
                        local_80 = (ulonglong)(uVar17 + 0x18);
                        local_50 = (uint *)FUN_140002c10(local_80 + 0x8000);
                        if (local_50 != (uint *)0x0) {
                          uVar23 = local_f0 - 0x20;
                          if (uVar23 >> 0x20 == 0) {
                            uVar32 = (uint)((uVar23 & 0xffffffff) / (local_80 & 0xffffffff));
                          }
                          else {
                            uVar32 = (uint)((longlong)uVar23 / (longlong)local_80);
                          }
                          local_78 = (longlong)local_50 + (ulonglong)uVar17 + 0x18;
                          local_100 = local_50 + 6;
                          local_f8 = (ulonglong)(uVar32 + 0x1000) + 0xffffffff021 >> 0xc;
                          local_e0 = (ulonglong)uVar32;
                          local_88 = (ulonglong)((uint)(local_88 >> 0x10) & 0xffff | (uint)local_90)
                          ;
                          local_e8 = (ulonglong)
                                     ((int)local_60 + (int)local_58 + (uint)local_90 + (int)local_68
                                     + 0x18);
                          local_58 = 0;
                          uVar17 = 0;
                          iVar30 = 0;
                          uVar32 = 0;
                          do {
                            local_68 = (ulonglong)uVar17 + 0xfde;
                            if (local_e0 <= (ulonglong)uVar17 + 0xfde) {
                              local_68 = local_e0;
                            }
                            local_94 = uVar17;
                            local_44 = uVar32;
                            uVar23 = FUN_1400257b0(param_1,uVar32,&local_108);
                            uVar23 = uVar23 & 0xffffffff;
                            if (local_108 == 0) break;
                            uVar21 = (ulonglong)(local_44 * 0x1000 + 0xfde);
                            if (local_e0 < uVar21) {
                              uVar21 = local_e0;
                            }
                            uVar17 = local_44 * 0x1000 - 0x21;
                            if (local_44 == 0) {
                              uVar17 = 1;
                            }
                            lVar24 = *(longlong *)(param_1 + 0x30);
                            uVar29 = (ulonglong)local_44;
                            *(longlong *)(lVar24 + uVar29 * 8) = local_78;
                            if ((uint)uVar21 < uVar17) {
                              lVar31 = local_108;
                            }
                            else {
                              local_d8 = local_108;
                              local_68 = local_68 + 1;
                              local_60 = (ulonglong)uVar17;
                              lVar24 = (local_60 - 1) * local_e8 + 0x20;
                              local_d0 = uVar29;
                              do {
                                local_90 = lVar24;
                                uVar23 = (**(code **)(**(longlong **)(param_1 + 0x10) + 0x10))
                                                   (*(longlong **)(param_1 + 0x10),local_50,local_80
                                                   );
                                if ((int)uVar23 != 0) {
LAB_140025751:
                                  uVar23 = uVar23 & 0xffffffff;
LAB_140025759:
                                  *(longlong *)(*(longlong *)(param_1 + 0x30) + local_d0 * 8) =
                                       local_d8;
                                  lVar24 = 0x88;
                                  if (local_44 != 0) {
                                    lVar24 = 0;
                                  }
                                  FUN_1400d2d90((undefined8 *)(local_d8 + lVar24),
                                                (undefined8 *)(local_78 + lVar24),0x8000 - lVar24);
                                  goto LAB_140025791;
                                }
                                uVar22 = FUN_140025a30(param_1,&local_9c,&local_98,local_100,
                                                       local_50);
                                if ((int)uVar22 == 0) {
                                  uVar23 = 0;
                                  goto LAB_140025759;
                                }
                                uVar23 = FUN_1400242b0(param_1,(uint)local_60,local_9c);
                                if ((int)uVar23 != 0) goto LAB_140025751;
                                if (local_98 != 0) {
                                  *(int *)(param_1 + 0x58) = (int)local_60;
                                  *(uint *)(param_1 + 0x5c) = local_98;
                                  *(short *)(param_1 + 0x56) = (short)local_88;
                                  local_58 = (ulonglong)*(uint *)(param_1 + 0x60);
                                  iVar30 = *(int *)(param_1 + 100);
                                }
                                local_60 = local_60 + 1;
                                lVar24 = local_90 + local_e8;
                              } while (local_68 != local_60);
                              lVar24 = *(longlong *)(param_1 + 0x30);
                              uVar23 = 0;
                              lVar31 = local_d8;
                              uVar29 = local_d0;
                            }
                            *(longlong *)(lVar24 + uVar29 * 8) = lVar31;
                            lVar24 = 0;
                            if (local_44 == 0) {
                              lVar24 = 0x88;
                            }
                            FUN_1400d2d90((undefined8 *)(lVar31 + lVar24),
                                          (undefined8 *)(local_78 + lVar24),0x8000 - lVar24);
                            uVar32 = local_44 + 1;
                            uVar17 = local_94 + 0x1000;
                          } while (uVar32 <= (uint)local_f8);
LAB_140025791:
                          FUN_140002d50((longlong)local_50);
                          iVar20 = (int)local_58;
                          if ((int)uVar23 == 0) goto LAB_140025279;
                        }
                      }
                    }
                    else {
                      uVar23 = 0xe;
                      FUN_140005f90(0xe,(undefined1 (*) [16])"%s at line %d of [%.10s]",
                                    2.65300934266133e-314,0xf0ed);
                    }
                    goto LAB_140024eec;
                  }
                }
              }
              iVar20 = 0;
              iVar30 = 0;
            }
LAB_140025279:
            *(int *)(param_1 + 0x60) = iVar20;
            *(int *)(param_1 + 100) = iVar30;
            puVar4 = (undefined4 *)**(longlong **)(param_1 + 0x30);
            *(undefined1 *)(param_1 + 0x54) = 1;
            *(undefined4 *)(param_1 + 0x48) = 0x2de218;
            iVar19 = *(int *)(param_1 + 0x4c) + *(int *)(param_1 + 0x50) + 0x5bc430;
            iVar26 = *(int *)(param_1 + 0x54) + *(int *)(param_1 + 0x4c) + iVar19 + 0x2de218;
            iVar19 = iVar19 + *(int *)(param_1 + 0x58) + iVar26;
            iVar26 = iVar26 + *(int *)(param_1 + 0x5c) + iVar19;
            iVar20 = iVar19 + iVar20 + iVar26;
            iVar19 = iVar26 + iVar30 + iVar20;
            iVar30 = iVar20 + *(int *)(param_1 + 0x68) + iVar19;
            *(int *)(param_1 + 0x70) = iVar30;
            *(int *)(param_1 + 0x74) = iVar19 + *(int *)(param_1 + 0x6c) + iVar30;
            uVar5 = *(undefined4 *)(param_1 + 0x48);
            uVar6 = *(undefined4 *)(param_1 + 0x4c);
            uVar7 = *(undefined4 *)(param_1 + 0x50);
            uVar8 = *(undefined4 *)(param_1 + 0x54);
            uVar9 = *(undefined4 *)(param_1 + 0x58);
            uVar10 = *(undefined4 *)(param_1 + 0x5c);
            uVar11 = *(undefined4 *)(param_1 + 0x60);
            uVar12 = *(undefined4 *)(param_1 + 100);
            uVar13 = *(undefined4 *)(param_1 + 0x6c);
            uVar14 = *(undefined4 *)(param_1 + 0x70);
            uVar15 = *(undefined4 *)(param_1 + 0x74);
            puVar4[0x14] = *(undefined4 *)(param_1 + 0x68);
            puVar4[0x15] = uVar13;
            puVar4[0x16] = uVar14;
            puVar4[0x17] = uVar15;
            puVar4[0x10] = uVar9;
            puVar4[0x11] = uVar10;
            puVar4[0x12] = uVar11;
            puVar4[0x13] = uVar12;
            puVar4[0xc] = uVar5;
            puVar4[0xd] = uVar6;
            puVar4[0xe] = uVar7;
            puVar4[0xf] = uVar8;
            if (*(char *)(param_1 + 0x3f) != '\x02') {
              (**(code **)(**(longlong **)(param_1 + 8) + 0x78))();
            }
            uVar5 = *(undefined4 *)(param_1 + 0x48);
            uVar6 = *(undefined4 *)(param_1 + 0x4c);
            uVar7 = *(undefined4 *)(param_1 + 0x50);
            uVar8 = *(undefined4 *)(param_1 + 0x54);
            uVar9 = *(undefined4 *)(param_1 + 0x58);
            uVar10 = *(undefined4 *)(param_1 + 0x5c);
            uVar11 = *(undefined4 *)(param_1 + 0x60);
            uVar12 = *(undefined4 *)(param_1 + 100);
            uVar13 = *(undefined4 *)(param_1 + 0x6c);
            uVar14 = *(undefined4 *)(param_1 + 0x70);
            uVar15 = *(undefined4 *)(param_1 + 0x74);
            puVar4[8] = *(undefined4 *)(param_1 + 0x68);
            puVar4[9] = uVar13;
            puVar4[10] = uVar14;
            puVar4[0xb] = uVar15;
            puVar4[4] = uVar9;
            puVar4[5] = uVar10;
            puVar4[6] = uVar11;
            puVar4[7] = uVar12;
            *puVar4 = uVar5;
            puVar4[1] = uVar6;
            puVar4[2] = uVar7;
            puVar4[3] = uVar8;
            lVar24 = **(longlong **)(param_1 + 0x30);
            *(undefined4 *)(lVar24 + 0x60) = 0;
            *(undefined4 *)(lVar24 + 0x80) = *(undefined4 *)(param_1 + 0x58);
            *(undefined4 *)(lVar24 + 100) = 0;
            if (*(char *)(param_1 + 0x3f) == '\0') {
              uVar17 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))
                                 (*(longlong **)(param_1 + 8),4,1,10);
              if (uVar17 != 5) {
                uVar23 = (ulonglong)uVar17;
                if (uVar17 != 0) goto LAB_140024eec;
                goto LAB_14002534e;
              }
LAB_1400253ae:
              if (*(char *)(param_1 + 0x3f) != '\0') goto LAB_1400253b8;
              uVar17 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))
                                 (*(longlong **)(param_1 + 8),5,1,10);
              if (uVar17 != 5) {
                uVar23 = (ulonglong)uVar17;
                if (uVar17 != 0) goto LAB_140024eec;
                goto LAB_1400253b8;
              }
LAB_1400253e2:
              if (*(char *)(param_1 + 0x3f) != '\0') goto LAB_1400253ec;
              uVar17 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))
                                 (*(longlong **)(param_1 + 8),6,1,10);
              if (uVar17 != 5) {
                uVar23 = (ulonglong)uVar17;
                if (uVar17 != 0) goto LAB_140024eec;
                goto LAB_1400253ec;
              }
LAB_140025416:
              if (*(char *)(param_1 + 0x3f) != '\0') goto LAB_140025420;
              uVar17 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))
                                 (*(longlong **)(param_1 + 8),7,1,10);
              uVar23 = (ulonglong)uVar17;
              if (uVar17 != 5) {
                if (uVar17 != 0) goto LAB_140024eec;
                goto LAB_140025420;
              }
            }
            else {
LAB_14002534e:
              *(uint *)(lVar24 + 0x68) =
                   -(uint)(*(uint *)(param_1 + 0x58) == 0) | *(uint *)(param_1 + 0x58);
              if (*(char *)(param_1 + 0x3f) == '\0') {
                (**(code **)(**(longlong **)(param_1 + 8) + 0x70))
                          (*(longlong **)(param_1 + 8),4,1,9);
                goto LAB_1400253ae;
              }
LAB_1400253b8:
              *(undefined4 *)(lVar24 + 0x6c) = 0xffffffff;
              if (*(char *)(param_1 + 0x3f) == '\0') {
                (**(code **)(**(longlong **)(param_1 + 8) + 0x70))
                          (*(longlong **)(param_1 + 8),5,1,9);
                goto LAB_1400253e2;
              }
LAB_1400253ec:
              *(undefined4 *)(lVar24 + 0x70) = 0xffffffff;
              if (*(char *)(param_1 + 0x3f) == '\0') {
                (**(code **)(**(longlong **)(param_1 + 8) + 0x70))
                          (*(longlong **)(param_1 + 8),6,1,9);
                goto LAB_140025416;
              }
LAB_140025420:
              *(undefined4 *)(lVar24 + 0x74) = 0xffffffff;
              uVar23 = 0;
              if (*(char *)(param_1 + 0x3f) == '\0') {
                (**(code **)(**(longlong **)(param_1 + 8) + 0x70))
                          (*(longlong **)(param_1 + 8),7,1,9);
              }
            }
            if (*(int *)(param_1 + 0x5c) != 0) {
              FUN_140005f90(0x11b,(undefined1 (*) [16])"recovered %d frames from WAL file %s",
                            (double)(ulonglong)*(uint *)(param_1 + 0x58),
                            *(undefined8 *)(param_1 + 0x80));
            }
          }
          else {
            uVar23 = (ulonglong)uVar17;
          }
LAB_140024eec:
          if (*(char *)(param_1 + 0x3f) == '\0') {
            (**(code **)(**(longlong **)(param_1 + 8) + 0x70))
                      (*(longlong **)(param_1 + 8),iVar18,2 - (uint)bVar2,9);
          }
        }
        *param_2 = 1;
        bVar16 = false;
      }
    }
    if ((cVar1 == '\0') && (*(undefined1 *)(param_1 + 0x40) = 0, *(char *)(param_1 + 0x3f) == '\0'))
    {
      (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(*(longlong **)(param_1 + 8),0,1,9);
      if (bVar16) goto LAB_140024fd0;
      goto LAB_140024fd9;
    }
    if (!bVar16) goto LAB_140024fd9;
LAB_140024fd0:
    if (*(int *)(param_1 + 0x48) == 0x2de218) goto LAB_140024fd9;
    uVar17 = 0xe;
    FUN_140005f90(0xe,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300934266133e-314,0xf578);
    if (*(char *)(param_1 + 0x46) == '\0') {
      return 0xe;
    }
  }
  iVar18 = *(int *)(param_1 + 0x28);
  if (0 < iVar18) {
    lVar24 = *(longlong *)(param_1 + 0x30);
    lVar31 = 0;
    do {
      lVar3 = *(longlong *)(lVar24 + lVar31 * 8);
      if (lVar3 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar18 = (*DAT_14011ca60)(lVar3);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar18;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar3);
        lVar24 = *(longlong *)(param_1 + 0x30);
        iVar18 = *(int *)(param_1 + 0x28);
      }
      *(undefined8 *)(lVar24 + lVar31 * 8) = 0;
      lVar31 = lVar31 + 1;
    } while (lVar31 < iVar18);
  }
  if (*(char *)(param_1 + 0x3f) != '\x02') {
    (**(code **)(**(longlong **)(param_1 + 8) + 0x80))(*(longlong **)(param_1 + 8),0);
  }
  *(undefined1 *)(param_1 + 0x46) = 0;
  uVar32 = 0xffffffff;
  if (uVar17 != 0x20a) {
    uVar32 = uVar17;
  }
LAB_1400250ba:
  *(undefined1 *)(param_1 + 0x3f) = 0;
  return (ulonglong)uVar32;
}


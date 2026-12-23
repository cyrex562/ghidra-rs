
uint FUN_140041970(uint *param_1,undefined8 *param_2,uint *param_3,uint *param_4)

{
  byte *pbVar1;
  byte bVar2;
  ushort uVar3;
  longlong *plVar4;
  undefined8 *puVar5;
  longlong lVar6;
  undefined8 uVar7;
  uint uVar8;
  uint uVar9;
  ulonglong uVar10;
  undefined8 *puVar11;
  uint *puVar12;
  undefined1 *puVar13;
  longlong *plVar14;
  uint *puVar15;
  longlong lVar16;
  byte bVar17;
  uint uVar18;
  ulonglong uVar19;
  char cVar20;
  undefined8 uVar21;
  uint *******pppppppuVar22;
  int iVar23;
  int iVar24;
  uint uVar25;
  ulonglong uVar26;
  undefined1 (*pauVar27) [16];
  uint *local_c8;
  longlong local_c0;
  undefined8 local_b8;
  undefined1 local_b0 [6];
  ushort uStack_aa;
  undefined4 local_9c;
  undefined4 local_98;
  longlong local_90;
  uint local_84;
  uint *local_80;
  longlong *local_78;
  uint *local_70;
  undefined8 *local_68;
  longlong local_60;
  uint local_54;
  uint local_50;
  uint local_4c;
  uint local_48;
  uint local_44;
  
  uVar9 = (uint)param_4;
  if ((char)*param_1 == '\x04') {
    return param_1[1];
  }
  uVar10 = (ulonglong)param_3 & 0xffffffff;
  lVar16 = *(longlong *)(param_1 + 2);
  plVar14 = *(longlong **)(lVar16 + 8);
  puVar15 = param_3;
  local_50 = uVar9;
  if ((*(byte *)((longlong)param_1 + 1) & 0x20) != 0) {
    puVar12 = (uint *)plVar14[2];
    if (puVar12 == (uint *)0x0) {
LAB_140041a1c:
      *(byte *)((longlong)param_1 + 1) = *(byte *)((longlong)param_1 + 1) & 0xdf;
    }
    else {
      uVar8 = param_1[0x14];
      do {
        if ((puVar12 != param_1) && ((uVar8 == 0 || (puVar12[0x14] == uVar8)))) {
          puVar15 = param_1;
          uVar8 = FUN_14002cfc0((byte *)puVar12,uVar8,(byte *)param_1);
          param_4 = (uint *)((ulonglong)param_4 & 0xffffffff);
          if (uVar8 != 0) {
            return uVar8;
          }
          goto joined_r0x000140041a13;
        }
        puVar12 = *(uint **)(puVar12 + 10);
      } while (puVar12 != (uint *)0x0);
      if (param_1 != (uint *)0x0) goto LAB_140041a1c;
    }
joined_r0x000140041a13:
    local_44 = 0;
    if ((uVar9 != 0) && (local_44 = 0, (char)param_1[0x15] < '\0')) {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x122bc);
      return 0xb;
    }
  }
  uVar21 = _local_b0;
  uVar8 = (uint)param_3;
  uVar9 = (uint)param_4;
  if (*(longlong *)(param_1 + 0x20) == 0) {
    if (*(char *)(lVar16 + 0x13) != '\0') {
      uVar25 = param_1[0x14];
      lVar6 = param_2[1];
      *(undefined1 *)(lVar16 + 0x13) = 0;
      for (puVar13 = *(undefined1 **)(*(longlong *)(lVar16 + 8) + 0x10);
          puVar13 != (undefined1 *)0x0; puVar13 = *(undefined1 **)(puVar13 + 0x28)) {
        if ((((puVar13[1] & 0x10) != 0) &&
            (*(undefined1 *)(lVar16 + 0x13) = 1, *(uint *)(puVar13 + 0x50) == uVar25)) &&
           (*(longlong *)(puVar13 + 0x30) == lVar6)) {
          *puVar13 = 1;
        }
      }
    }
    if (((*param_1 & 0x200) == 0) || (param_2[1] != *(longlong *)(param_1 + 0xc))) {
      if (uVar9 == 0) {
        uVar9 = uVar8 >> 3 & 1;
        puVar15 = (uint *)(ulonglong)uVar9;
        param_4 = &local_50;
        uVar19 = FUN_140040f20((byte *)param_1,param_2[1],uVar9,param_4);
        if ((uint)uVar19 != 0) {
          return (uint)uVar19;
        }
        local_44 = 0;
      }
    }
    else if ((*(short *)((longlong)param_1 + 0x46) != 0) &&
            (param_1[0x10] == *(int *)(param_2 + 5) + *(int *)((longlong)param_2 + 0x24))) {
      uVar9 = FUN_140047d10((longlong)param_1,(longlong)param_2);
      return uVar9;
    }
  }
  else {
    if (((ulonglong)param_3 & 2) == 0 && uVar9 == 0) {
      if (*(ushort *)(param_2 + 4) == 0) {
        puVar15 = (uint *)param_2[1];
        uVar19 = FUN_140045ed0((byte *)param_1,(byte *)*param_2,(longlong)puVar15,
                               (uint)((ulonglong)param_3 >> 3) & 1,(int *)&local_50);
        uVar9 = (uint)uVar19;
      }
      else {
        local_b8 = param_2[3];
        local_b0._0_3_ = CONCAT12(0,*(ushort *)(param_2 + 4));
        uVar7 = _local_b0;
        uStack_aa._1_1_ = SUB81(uVar21,7);
        _local_b0 = (uint7)(uint6)SUB86(uVar7,0);
        puVar15 = &local_50;
        local_c0 = *(longlong *)(param_1 + 0x20);
        uVar19 = FUN_140041280((byte *)param_1,&local_c0,(int *)puVar15);
        uVar9 = (uint)uVar19;
      }
      if (uVar9 != 0) {
        return uVar9;
      }
      param_4 = (uint *)(ulonglong)local_50;
      local_44 = 0;
      uVar9 = local_50;
    }
    if (uVar9 == 0) {
      FUN_14002d200((longlong)param_1);
      if (*(longlong *)(param_1 + 0xc) == param_2[1]) {
        _local_b0 = *param_2;
        local_9c = (undefined4)*(longlong *)(param_1 + 0xc);
        local_98 = 0;
        uVar9 = FUN_140047d10((longlong)param_1,(longlong)&local_c0);
        return uVar9;
      }
    }
  }
  lVar16 = *(longlong *)(param_1 + 0x22);
  if (*(int *)(lVar16 + 0x14) < 0) {
    if (1 < (byte)*param_1) {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x12320);
      return 0xb;
    }
    uVar9 = FUN_140047f50(lVar16);
    if (uVar9 != 0) {
      return uVar9;
    }
  }
  local_c8 = (uint *)plVar14[0x11];
  local_70 = local_c8;
  if (uVar8 < 0x80) {
    bVar2 = *(byte *)(lVar16 + 10);
    uVar10 = (ulonglong)bVar2;
    local_80 = param_1;
    local_78 = plVar14;
    local_68 = param_2;
    local_4c = uVar8;
    if (*(char *)(lVar16 + 1) == '\0') {
      puVar11 = (undefined8 *)*param_2;
      uVar19 = param_2[1];
      uVar9 = (uint)uVar19;
      bVar17 = (byte)uVar19;
      if (uVar9 < 0x80) {
        *(byte *)((longlong)local_c8 + uVar10) = bVar17;
        uVar9 = 1;
      }
      else {
        pbVar1 = (byte *)((longlong)local_c8 + uVar10);
        if ((ulonglong)(longlong)(int)uVar9 < 0x80) {
          *pbVar1 = bVar17;
          uVar9 = 1;
        }
        else if (uVar9 < 0x4000) {
          *pbVar1 = (byte)(uVar19 >> 7) | 0x80;
          pbVar1[1] = bVar17 & 0x7f;
          uVar9 = 2;
        }
        else {
          uVar10 = FUN_140046070(pbVar1,(longlong)(int)uVar9);
          uVar9 = (uint)uVar10 & 0xff;
        }
      }
      iVar23 = uVar9 + bVar2;
      uVar26 = uVar19 & 0xffffffff;
    }
    else {
      uVar19 = (ulonglong)*(int *)((longlong)param_2 + 0x24);
      uVar26 = (longlong)*(int *)(param_2 + 5) + uVar19;
      puVar11 = (undefined8 *)param_2[2];
      if ((uint)uVar26 < 0x80) {
        *(byte *)((longlong)local_c8 + uVar10) = (byte)uVar26;
        uVar9 = 1;
      }
      else {
        pbVar1 = (byte *)((longlong)local_c8 + uVar10);
        if ((uint)uVar26 < 0x4000) {
          *pbVar1 = (byte)(uVar26 >> 7) | 0x80;
          pbVar1[1] = (byte)uVar26 & 0x7f;
          uVar9 = 2;
        }
        else {
          uVar10 = FUN_140046070(pbVar1,uVar26);
          uVar9 = (uint)uVar10 & 0xff;
        }
      }
      uVar9 = uVar9 + bVar2;
      pbVar1 = (byte *)((longlong)local_c8 + (ulonglong)uVar9);
      uVar10 = local_68[1];
      if (uVar10 < 0x80) {
        *pbVar1 = (byte)uVar10;
        iVar23 = uVar9 + 1;
      }
      else if (uVar10 < 0x4000) {
        *pbVar1 = (byte)(uVar10 >> 7) | 0x80;
        pbVar1[1] = (byte)uVar10 & 0x7f;
        iVar23 = uVar9 + 2;
      }
      else {
        uVar10 = FUN_140046070(pbVar1,uVar10);
        iVar23 = (int)uVar10 + uVar9;
      }
    }
    pauVar27 = (undefined1 (*) [16])((longlong)iVar23 + (longlong)local_c8);
    iVar24 = (int)uVar26;
    if ((int)(uint)*(ushort *)(lVar16 + 0xe) < iVar24) {
      uVar3 = *(ushort *)(lVar16 + 0x10);
      plVar4 = *(longlong **)(lVar16 + 0x48);
      uVar9 = (int)plVar4[7] - 4;
      param_4 = (uint *)(ulonglong)uVar9;
      uVar9 = (iVar24 - (uint)uVar3) % uVar9 + (uint)uVar3;
      if ((int)(uint)*(ushort *)(lVar16 + 0xe) < (int)uVar9) {
        uVar9 = (uint)uVar3;
      }
      local_48 = uVar9 + iVar23 + 4;
      local_c8 = (uint *)((longlong)(int)(uVar9 + iVar23) + (longlong)local_c8);
      local_54 = 0;
      local_60 = 0;
      local_90 = lVar16;
LAB_140041ed7:
      do {
        uVar25 = (uint)uVar26;
        uVar8 = uVar9;
        if ((int)uVar25 < (int)uVar9) {
          uVar8 = uVar25;
        }
        uVar18 = (uint)uVar19;
        if ((int)uVar18 < (int)uVar8) {
          if ((int)uVar18 < 1) {
            puVar15 = (uint *)(longlong)(int)uVar8;
            FUN_1400d1de0(pauVar27,0,(ulonglong)puVar15);
            uVar26 = (ulonglong)(uVar25 - uVar8);
            if (uVar25 - uVar8 == 0 || (int)uVar25 < (int)uVar8) goto LAB_1400420ef;
          }
          else {
            puVar15 = (uint *)(uVar19 & 0xffffffff);
            FUN_1400d2d90((undefined8 *)pauVar27,puVar11,(ulonglong)puVar15);
            uVar26 = (ulonglong)(uVar25 - uVar18);
            uVar8 = uVar18;
            if (uVar25 - uVar18 == 0 || (int)uVar25 < (int)uVar18) goto LAB_1400420ef;
          }
        }
        else {
          puVar15 = (uint *)(longlong)(int)uVar8;
          FUN_1400d2d90((undefined8 *)pauVar27,puVar11,(ulonglong)puVar15);
          uVar26 = (ulonglong)(uVar25 - uVar8);
          if (uVar25 - uVar8 == 0 || (int)uVar25 < (int)uVar8) goto LAB_1400420ef;
        }
        uVar25 = local_54;
        pauVar27 = (undefined1 (*) [16])(*pauVar27 + (int)uVar8);
        puVar11 = (undefined8 *)((longlong)puVar11 + (longlong)(int)uVar8);
        uVar19 = (ulonglong)(uVar18 - uVar8);
        uVar9 = uVar9 - uVar8;
        if (uVar9 == 0) {
          local_c0 = 0;
          if (*(char *)((longlong)plVar4 + 0x21) != '\0') {
            do {
              uVar8 = local_54;
              local_54 = uVar8 + 1;
              uVar9 = 0;
              if (1 < local_54) {
                iVar23 = (uVar8 - 1) - (uVar8 - 1) % (*(uint *)(plVar4 + 7) / 5 + 1);
                uVar9 = iVar23 + (uint)(iVar23 + 1U ==
                                       DAT_14011ca20 / *(uint *)((longlong)plVar4 + 0x34)) + 2;
              }
            } while ((local_54 == uVar9) ||
                    (uVar8 == DAT_14011ca20 / *(uint *)((longlong)plVar4 + 0x34)));
            local_54 = uVar8 + 1;
          }
          param_4 = (uint *)(ulonglong)local_54;
          puVar15 = &local_54;
          uVar10 = FUN_14002db10(plVar4,&local_c0,puVar15,(longlong *)param_4,'\0');
          uVar18 = local_54;
          uVar9 = (uint)uVar10;
          local_84 = uVar9;
          if ((*(char *)((longlong)plVar4 + 0x21) == '\0') || (uVar9 != 0)) {
            if (uVar9 == 0) goto LAB_140042015;
            uVar10 = (ulonglong)local_4c;
            plVar14 = local_78;
            lVar16 = local_90;
            param_2 = local_68;
            param_1 = local_80;
            uVar8 = local_48;
          }
          else {
            cVar20 = '\x04' - (uVar25 == 0);
            puVar15 = (uint *)CONCAT71((int7)((ulonglong)puVar15 >> 8),cVar20);
            param_4 = (uint *)(ulonglong)uVar25;
            FUN_14002f2c0(plVar4,local_54,cVar20,uVar25,&local_84);
            uVar8 = local_48;
            param_2 = local_68;
            plVar14 = local_78;
            param_1 = local_80;
            uVar9 = local_84;
            lVar16 = local_90;
            if (local_84 == 0) {
LAB_140042015:
              *local_c8 = uVar18 >> 0x18 | (uVar18 & 0xff0000) >> 8 | (uVar18 & 0xff00) << 8 |
                          uVar18 << 0x18;
              if (local_60 != 0) {
                puVar5 = *(undefined8 **)(local_60 + 0x70);
                if ((*(byte *)((longlong)puVar5 + 0x34) & 0x20) == 0) {
                  FUN_1400208a0(puVar5);
                }
                else {
                  lVar16 = puVar5[5];
                  *(int *)(lVar16 + 0x98) = *(int *)(lVar16 + 0x98) + -1;
                  puVar5[4] = *(undefined8 *)(lVar16 + 0xa8);
                  *(undefined8 **)(lVar16 + 0xa8) = puVar5;
                  param_4 = (uint *)**(undefined8 **)(lVar16 + 0x48);
                  (**(code **)(param_4 + 0x24))
                            (*(undefined8 **)(lVar16 + 0x48),
                             (ulonglong)(*(int *)(puVar5 + 6) - 1) * *(longlong *)(lVar16 + 0xc0),
                             puVar5[1]);
                }
              }
              local_c8 = *(uint **)(local_c0 + 0x50);
              *local_c8 = 0;
              local_60 = local_c0;
              pauVar27 = (undefined1 (*) [16])(*(longlong *)(local_c0 + 0x50) + 4);
              uVar9 = (int)plVar4[7] - 4;
              goto LAB_140041ed7;
            }
            uVar10 = (ulonglong)local_4c;
            if (local_c0 != 0) {
              puVar11 = *(undefined8 **)(local_c0 + 0x70);
              if ((*(byte *)((longlong)puVar11 + 0x34) & 0x20) == 0) {
                FUN_1400208a0(puVar11);
              }
              else {
                lVar6 = puVar11[5];
                *(int *)(lVar6 + 0x98) = *(int *)(lVar6 + 0x98) + -1;
                puVar11[4] = *(undefined8 *)(lVar6 + 0xa8);
                *(undefined8 **)(lVar6 + 0xa8) = puVar11;
                puVar15 = (uint *)puVar11[1];
                param_4 = (uint *)**(undefined8 **)(lVar6 + 0x48);
                (**(code **)(param_4 + 0x24))
                          (*(undefined8 **)(lVar6 + 0x48),
                           (ulonglong)(*(int *)(puVar11 + 6) - 1) * *(longlong *)(lVar6 + 0xc0));
              }
            }
          }
          if (local_60 == 0) goto LAB_140042225;
          puVar11 = *(undefined8 **)(local_60 + 0x70);
          bVar2 = *(byte *)((longlong)puVar11 + 0x34);
          goto joined_r0x00014004211a;
        }
      } while( true );
    }
    uVar8 = 4;
    if (4 < iVar23 + iVar24) {
      uVar8 = iVar23 + iVar24;
    }
    iVar23 = (int)uVar19;
    FUN_1400d2d90((undefined8 *)pauVar27,puVar11,(longlong)iVar23);
    puVar15 = (uint *)(longlong)(iVar24 - iVar23);
    uVar9 = 0;
    FUN_1400d1de0((undefined1 (*) [16])((longlong)*pauVar27 + (longlong)iVar23),0,(ulonglong)puVar15
                 );
    uVar10 = (ulonglong)local_4c;
    plVar14 = local_78;
    param_2 = local_68;
    param_1 = local_80;
    goto LAB_140042225;
  }
  local_44 = 0;
  uVar8 = 4;
  if (4 < (int)*(uint *)(plVar14 + 0x12)) {
    uVar8 = *(uint *)(plVar14 + 0x12);
  }
  if ((*(char *)((longlong)plVar14 + 0x21) != '\0') && (*(ushort *)(lVar16 + 0xe) < uVar8)) {
    puVar15 = (uint *)&local_c0;
    (**(code **)(lVar16 + 0x80))(lVar16,local_c8);
    uVar9 = 0;
    if (local_b0._0_4_ != (uint)(ushort)local_b0._4_2_) {
      uVar9 = *(uint *)((longlong)local_70 + ((ulonglong)uVar8 - 4));
      param_4 = (uint *)(ulonglong)*(uint *)(lVar16 + 4);
      puVar15 = (uint *)CONCAT71((int7)((ulonglong)puVar15 >> 8),3);
      FUN_14002f2c0(plVar14,uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 |
                            uVar9 << 0x18,'\x03',*(uint *)(lVar16 + 4),&local_44);
      uVar9 = local_44;
    }
    goto LAB_140042229;
  }
  goto LAB_140042232;
LAB_1400420ef:
  uVar9 = 0;
  lVar16 = local_90;
  param_1 = local_80;
  plVar14 = local_78;
  param_2 = local_68;
  uVar8 = local_48;
  if (local_60 == 0) {
    uVar10 = (ulonglong)local_4c;
  }
  else {
    puVar11 = *(undefined8 **)(local_60 + 0x70);
    bVar2 = *(byte *)((longlong)puVar11 + 0x34);
    uVar10 = (ulonglong)local_4c;
joined_r0x00014004211a:
    if ((bVar2 & 0x20) == 0) {
      FUN_1400208a0(puVar11);
    }
    else {
      lVar6 = puVar11[5];
      *(int *)(lVar6 + 0x98) = *(int *)(lVar6 + 0x98) + -1;
      puVar11[4] = *(undefined8 *)(lVar6 + 0xa8);
      *(undefined8 **)(lVar6 + 0xa8) = puVar11;
      puVar15 = (uint *)puVar11[1];
      param_4 = (uint *)**(undefined8 **)(lVar6 + 0x48);
      (**(code **)(param_4 + 0x24))
                (*(undefined8 **)(lVar6 + 0x48),
                 (ulonglong)(*(int *)(puVar11 + 6) - 1) * *(longlong *)(lVar6 + 0xc0));
    }
  }
LAB_140042225:
  local_44 = uVar9;
LAB_140042229:
  if (uVar9 != 0) {
    return uVar9;
  }
LAB_140042232:
  uVar3 = *(ushort *)((longlong)param_1 + 0x56);
  uVar19 = (ulonglong)uVar3;
  if (local_50 == 0) {
    if (*(ushort *)(lVar16 + 0x18) <= uVar3) {
      uVar21 = 0x12344;
LAB_140042439:
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar21
                   );
      return 0xb;
    }
    local_48 = uVar8;
    uVar9 = FUN_14000bb90(*(longlong *)(lVar16 + 0x70),uVar19,puVar15,(longlong *)param_4);
    if (uVar9 != 0) {
      return uVar9;
    }
    puVar15 = (uint *)((ulonglong)
                       (CONCAT11(*(undefined1 *)(*(longlong *)(lVar16 + 0x60) + uVar19 * 2),
                                 *(undefined1 *)(*(longlong *)(lVar16 + 0x60) + 1 + uVar19 * 2)) &
                       *(ushort *)(lVar16 + 0x1a)) + *(longlong *)(lVar16 + 0x50));
    if (*(char *)(lVar16 + 8) == '\0') {
      *local_70 = *puVar15;
    }
    (**(code **)(lVar16 + 0x80))(lVar16,puVar15,&local_c0);
    uVar9 = 0;
    if (local_b0._0_4_ != (uint)(ushort)local_b0._4_2_) {
      uVar9 = FUN_140046a30(lVar16,(longlong)puVar15,(longlong)&local_c0);
    }
    *(byte *)((longlong)param_1 + 1) = *(byte *)((longlong)param_1 + 1) & 0xfb;
    local_44 = uVar9;
    if (local_48 == uStack_aa) {
      if ((local_b0._0_4_ == (uint)(ushort)local_b0._4_2_) &&
         ((*(char *)((longlong)plVar14 + 0x21) == '\0' || (local_48 < *(ushort *)(lVar16 + 0x10)))))
      {
        if (puVar15 < (uint *)(*(longlong *)(lVar16 + 0x50) + (ulonglong)*(byte *)(lVar16 + 9) + 10)
           ) {
          uVar21 = 0x1235f;
        }
        else {
          if ((longlong)puVar15 + (ulonglong)local_48 <= *(ulonglong *)(lVar16 + 0x58)) {
            FUN_1400d2d90((undefined8 *)puVar15,(undefined8 *)local_70,(ulonglong)local_48);
            return 0;
          }
          uVar21 = 0x12362;
        }
        goto LAB_140042439;
      }
    }
    FUN_140048120(lVar16,(uint)uVar3,(uint)uStack_aa,(int *)&local_44);
    if (local_44 != 0) {
      return local_44;
    }
    uVar8 = local_48;
  }
  else if ((int)local_50 < 0) {
    if (*(short *)(lVar16 + 0x18) != 0) {
      *(ushort *)((longlong)param_1 + 0x56) = uVar3 + 1;
      uVar19 = (ulonglong)(ushort)(uVar3 + 1);
      *(byte *)((longlong)param_1 + 1) = *(byte *)((longlong)param_1 + 1) & 0xfd;
    }
  }
  else {
  }
  pppppppuVar22 = (uint *******)(ulonglong)uVar8;
  puVar15 = local_70;
  FUN_140048250(lVar16,(int)uVar19,local_70,(longlong *)pppppppuVar22,(uint *)0x0,0,&local_44);
  *(undefined2 *)((longlong)param_1 + 0x46) = 0;
  if (*(char *)(lVar16 + 0xc) == '\0') {
    uVar9 = local_44;
  }
  else {
    *(byte *)((longlong)param_1 + 1) = *(byte *)((longlong)param_1 + 1) & 0xfd;
    uVar19 = FUN_140048590((char *)param_1,uVar19,(char *)puVar15,pppppppuVar22);
    *(undefined1 *)(*(longlong *)(param_1 + 0x22) + 0xc) = 0;
    *(undefined1 *)param_1 = 1;
    uVar9 = (uint)uVar19;
    if (((uint)uVar19 == 0 & (byte)(uVar10 >> 1) & 0x7f) == 1) {
      FUN_14002d050((longlong)param_1);
      uVar9 = 0;
      if (*(longlong *)(param_1 + 0x20) != 0) {
        puVar11 = (undefined8 *)FUN_140002c10(param_2[1]);
        *(undefined8 **)(param_1 + 6) = puVar11;
        if (puVar11 == (undefined8 *)0x0) {
          uVar9 = 7;
        }
        else {
          FUN_1400d2d90(puVar11,(undefined8 *)*param_2,param_2[1]);
        }
      }
      *(undefined1 *)param_1 = 3;
      *(undefined8 *)(param_1 + 0x12) = param_2[1];
    }
  }
  return uVar9;
}


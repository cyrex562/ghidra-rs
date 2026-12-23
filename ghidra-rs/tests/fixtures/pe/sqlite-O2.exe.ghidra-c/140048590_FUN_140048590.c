
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_140048590(char *param_1,undefined8 param_2,char *param_3,uint *******param_4)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  int *piVar3;
  byte bVar4;
  uint **********ppppppppppuVar5;
  uint *********pppppppppuVar6;
  uint **********ppppppppppuVar7;
  uint **********ppppppppppuVar8;
  uint *puVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined8 uVar13;
  longlong lVar14;
  undefined8 *puVar15;
  longlong *plVar16;
  ushort uVar17;
  ushort uVar18;
  int iVar19;
  uint uVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  ulonglong uVar24;
  undefined8 uVar25;
  longlong lVar26;
  undefined1 *puVar27;
  char *pcVar28;
  uint **********ppppppppppuVar29;
  uint ***********pppppppppppuVar30;
  ulonglong uVar31;
  uint ***********pppppppppppuVar32;
  char cVar33;
  int iVar34;
  uint uVar35;
  ulonglong uVar36;
  uint ************ppppppppppppuVar37;
  uint uVar38;
  ulonglong uVar39;
  uint ************ppppppppppppuVar40;
  longlong lVar41;
  ulonglong uVar42;
  char *pcVar43;
  uint ************ppppppppppppuVar44;
  char *pcVar45;
  uint ***********pppppppppppuVar46;
  undefined8 *puVar47;
  uint ************ppppppppppppuVar48;
  bool bVar49;
  char *in_stack_fffffffffffffce8;
  uint auStack_2f8 [8];
  undefined8 local_2d7;
  undefined2 auStack_2ca [5];
  ulonglong local_2c0;
  ulonglong local_2b8;
  uint ************local_2b0;
  uint ************local_2a8;
  ulonglong local_2a0;
  longlong alStack_298 [3];
  undefined8 local_280;
  uint **********local_278 [4];
  uint ***********local_258;
  uint ***********pppppppppppuStack_250;
  uint ************local_248;
  uint ***********pppppppppppuStack_240;
  uint **********local_238 [5];
  undefined8 uStack_210;
  int iStack_20c;
  undefined8 local_208;
  undefined8 uStack_200;
  undefined8 local_1f8;
  uint ************local_1f0;
  ulonglong local_1e8;
  uint *local_1e0;
  uint ************local_1d8;
  undefined8 local_1d0;
  uint local_1c0;
  ushort local_1bc;
  ushort local_1ba;
  undefined8 local_1b8;
  uint local_1a8;
  ushort local_1a4;
  ushort local_1a2;
  undefined8 uStack_188;
  uint local_180 [6];
  undefined8 *local_168;
  ulonglong local_160;
  undefined4 local_158;
  undefined1 local_154;
  ulonglong local_150;
  uint ***********local_148 [4];
  uint local_124;
  uint ************local_120;
  undefined8 *local_118;
  char *local_110;
  uint ***********local_108;
  undefined8 local_100;
  undefined8 local_f8;
  ulonglong local_d8;
  uint ***********local_d0;
  uint local_c4;
  char *local_c0;
  undefined8 local_b8;
  uint ************local_a0;
  uint ************local_98;
  longlong *local_90;
  ulonglong local_88;
  char local_79;
  uint ************local_78;
  uint ***********local_70;
  uint ***********local_68;
  byte local_5d;
  uint **********local_5c [3];
  
  local_2c0 = (ulonglong)(uint)(*(int *)(*(longlong *)(param_1 + 0x20) + 0x38) * 2) / 3;
  puVar47 = (undefined8 *)0x0;
  pppppppppppuVar46 = *(uint ************)(param_1 + 0x88);
  local_110 = param_1;
LAB_14004861a:
  if (((int)*(uint *)((longlong)pppppppppppuVar46 + 0x14) < 0) &&
     (iVar19 = FUN_140047f50((longlong)pppppppppppuVar46), iVar19 != 0)) {
    uVar42 = 0;
  }
  else if (*(char *)((longlong)pppppppppppuVar46 + 0xc) == '\0') {
    uVar42 = 0;
    if (((int)local_2c0 < (int)*(uint *)((longlong)pppppppppppuVar46 + 0x14)) &&
       (cVar33 = param_1[0x54], cVar33 != '\0')) {
LAB_14004869d:
      pcVar43 = *(char **)(param_1 + (longlong)cVar33 * 8 + 0x88);
      uVar17 = *(ushort *)(param_1 + (longlong)cVar33 * 2 + 0x56);
      lVar41 = *(longlong *)(pcVar43 + 0x70);
      lVar26 = *(longlong *)(lVar41 + 0x28);
      if (((*(byte *)(lVar41 + 0x34) & 4) != 0) &&
         (*(uint *)(lVar41 + 0x30) <= *(uint *)(lVar26 + 0x20))) {
        if (*(int *)(lVar26 + 0x80) != 0) {
          uVar20 = FUN_1400225b0(lVar41);
          goto LAB_14004875e;
        }
LAB_140048769:
        if ((*(int *)(pcVar43 + 0x14) < 0) &&
           (uVar20 = FUN_140047f50((longlong)pcVar43), uVar20 != 0)) {
          uVar42 = (ulonglong)uVar20;
          goto LAB_140049a20;
        }
        local_c0 = pcVar43;
        if ((((*(char *)((longlong)pppppppppppuVar46 + 2) != '\0') &&
             (*(char *)((longlong)pppppppppppuVar46 + 0xc) == '\x01')) &&
            (*(short *)((longlong)pppppppppppuVar46 + 0x1c) == *(short *)(pppppppppppuVar46 + 3)))
           && ((*(int *)(pcVar43 + 4) != 1 && (*(ushort *)(pcVar43 + 0x18) == uVar17)))) {
          if (*(short *)((longlong)pppppppppppuVar46 + 0x1c) == 0) {
            in_stack_fffffffffffffce8 =
                 "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a";
            uVar42 = 0xb;
            param_3 = "database corruption";
            param_4 = (uint *******)0x11d3a;
            local_108 = pppppppppppuVar46;
            FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                          0x11d3a);
            pppppppppppuVar46 = local_108;
          }
          else {
            ppppppppppuVar5 = pppppppppppuVar46[9];
            in_stack_fffffffffffffce8 =
                 (char *)((ulonglong)in_stack_fffffffffffffce8 & 0xffffffffffffff00);
            param_3 = (char *)local_278;
            param_4 = (uint *******)0x0;
            local_108 = pppppppppppuVar46;
            uVar24 = FUN_14002db10((longlong *)ppppppppppuVar5,&local_1d0,(uint *)param_3,
                                   (longlong *)0x0,'\0');
            uVar42 = uVar24 & 0xffffffff;
            if ((int)uVar24 == 0) {
              local_148[0] = (uint ***********)local_108[5];
              local_f8._0_2_ = (*(code *)local_108[0xf])();
              pppppppppppuVar46 = (uint ***********)CONCAT44(local_1d0._4_4_,(uint)local_1d0);
              ppppppppppuVar7 = pppppppppppuVar46[9];
              ppppppppppuVar8 = pppppppppppuVar46[10];
              bVar4 = *(byte *)((longlong)pppppppppppuVar46 + 9);
              uVar42 = (ulonglong)bVar4;
              if (((ulonglong)ppppppppppuVar7[5] & 0xc) != 0) {
                FUN_1400d1de0((undefined1 (*) [16])((longlong)ppppppppppuVar8 + uVar42),0,
                              (ulonglong)(*(int *)(ppppppppppuVar7 + 7) - (uint)bVar4));
              }
              local_248 = local_148;
              *(undefined1 *)((longlong)ppppppppppuVar8 + uVar42) = 0xd;
              *(undefined4 *)((longlong)ppppppppppuVar8 + uVar42 + 1) = 0;
              *(undefined1 *)((longlong)ppppppppppuVar8 + uVar42 + 7) = 0;
              *(undefined1 *)((longlong)ppppppppppuVar8 + uVar42 + 5) =
                   *(undefined1 *)((longlong)ppppppppppuVar7 + 0x39);
              *(undefined1 *)((longlong)ppppppppppuVar8 + uVar42 + 6) =
                   *(undefined1 *)(ppppppppppuVar7 + 7);
              uVar20 = *(uint *)(ppppppppppuVar7 + 7);
              *(uint *)((longlong)pppppppppppuVar46 + 0x14) = uVar20 - (bVar4 + 8) & 0xffff;
              *(undefined1 *)(pppppppppppuVar46 + 1) = 1;
              *(undefined1 *)((longlong)pppppppppppuVar46 + 10) = 0;
              pppppppppppuVar46[0xf] = (uint **********)FUN_1400290f0;
              ppppppppppuVar29 = pppppppppppuVar46[9];
              *(undefined2 *)((longlong)pppppppppppuVar46 + 1) = 0x101;
              pppppppppppuVar46[0x10] = (uint **********)FUN_140029280;
              *(undefined2 *)((longlong)pppppppppppuVar46 + 0xe) =
                   *(undefined2 *)((longlong)ppppppppppuVar29 + 0x2e);
              *(undefined2 *)(pppppppppppuVar46 + 2) = *(undefined2 *)(ppppppppppuVar29 + 6);
              *(undefined1 *)((longlong)pppppppppppuVar46 + 0xb) =
                   *(undefined1 *)((longlong)ppppppppppuVar29 + 0x25);
              *(short *)((longlong)pppppppppppuVar46 + 0x12) = (short)(bVar4 + 8);
              pppppppppppuVar46[0xb] =
                   (uint **********)((ulonglong)uVar20 + (longlong)ppppppppppuVar8);
              pppppppppppuVar46[0xc] = (uint **********)((longlong)ppppppppppuVar8 + uVar42 + 8);
              pppppppppppuVar46[0xd] = ppppppppppuVar8;
              *(undefined1 *)((longlong)pppppppppppuVar46 + 0xc) = 0;
              *(short *)((longlong)pppppppppppuVar46 + 0x1a) =
                   (short)*(undefined4 *)((longlong)ppppppppppuVar7 + 0x34) + -1;
              *(undefined2 *)(pppppppppppuVar46 + 3) = 0;
              *(undefined1 *)pppppppppppuVar46 = 1;
              local_258 = (uint ***********)CONCAT44(local_258._4_4_,1);
              pppppppppppuStack_250 = local_108;
              pppppppppppuStack_240 = (uint ***********)&local_f8;
              local_238[0] = local_108[0xb];
              local_208 = CONCAT44(local_208._4_4_,2);
              param_3 = (char *)0x1;
              param_4 = (uint *******)pppppppppppuVar46;
              uVar42 = FUN_14004b7a0((longlong)&local_258,0,1,(longlong)pppppppppppuVar46);
              pcVar43 = local_c0;
              param_1 = local_110;
              local_b8._0_4_ = (uint)uVar42;
              if ((uint)local_b8 == 0) {
                *(uint *)((longlong)pppppppppppuVar46 + 0x14) =
                     (*(int *)(ppppppppppuVar5 + 7) -
                     ((uint)(ushort)local_f8 + (uint)*(ushort *)((longlong)pppppppppppuVar46 + 0x12)
                     )) - 2;
                if (*(char *)((longlong)ppppppppppuVar5 + 0x21) != '\0') {
                  in_stack_fffffffffffffce8 = (char *)&local_b8;
                  FUN_14002f2c0((longlong *)ppppppppppuVar5,(uint)local_278[0],'\x05',
                                *(uint *)(local_c0 + 4),(uint *)in_stack_fffffffffffffce8);
                  pppppppppppuVar32 = local_148[0];
                  if ((*(ushort *)(pppppppppppuVar46 + 2) < (ushort)local_f8) &&
                     ((uint)local_b8 == 0)) {
                    (*(code *)pppppppppppuVar46[0x10])(pppppppppppuVar46,local_148[0],&local_1b8);
                    if (local_1a4 < local_1a8) {
                      if ((pppppppppppuVar46[0xb] < pppppppppppuVar32) ||
                         ((uint ***********)((ulonglong)local_1a4 + (longlong)pppppppppppuVar32) <=
                          pppppppppppuVar46[0xb])) {
                        uVar20 = *(uint *)((longlong)pppppppppppuVar32 + ((ulonglong)local_1a2 - 4))
                        ;
                        in_stack_fffffffffffffce8 = (char *)&local_b8;
                        FUN_14002f2c0((longlong *)pppppppppppuVar46[9],
                                      uVar20 >> 0x18 | (uVar20 & 0xff0000) >> 8 |
                                      (uVar20 & 0xff00) << 8 | uVar20 << 0x18,'\x03',
                                      *(uint *)((longlong)pppppppppppuVar46 + 4),
                                      (uint *)in_stack_fffffffffffffce8);
                      }
                      else {
                        in_stack_fffffffffffffce8 =
                             "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a";
                        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",
                                      2.65300971172837e-314,0x105a9);
                        local_b8._0_4_ = 0xb;
                      }
                    }
                  }
                }
                pppppppppppuVar32 = local_108;
                uVar24 = (ulonglong)
                         (CONCAT11(*(undefined1 *)
                                    ((longlong)local_108[0xc] +
                                    (ulonglong)*(ushort *)(local_108 + 3) * 2 + -2),
                                   *(undefined1 *)
                                    ((longlong)local_108[0xc] +
                                    (ulonglong)*(ushort *)(local_108 + 3) * 2 + -1)) &
                         *(ushort *)((longlong)local_108 + 0x1a));
                uVar42 = 0;
                pcVar45 = (char *)((longlong)local_108[10] + uVar24);
                param_3 = (char *)((longlong)local_108[10] + uVar24 + 2);
                do {
                  pppppppppppuVar30 = (uint ***********)param_3;
                  pcVar28 = pcVar45;
                  param_3 = (char *)pppppppppppuVar30;
                  if (-1 < *pcVar28) break;
                  param_3 = (char *)((longlong)pppppppppppuVar30 + 1);
                  bVar49 = uVar42 < 8;
                  uVar42 = uVar42 + 1;
                  pcVar45 = pcVar28 + 1;
                } while (bVar49);
                param_4 = (uint *******)0x4;
                do {
                  cVar33 = *(char *)((longlong)pppppppppppuVar30 + -1);
                  local_148[0] = pppppppppppuVar30;
                  *(char *)((longlong)&local_2d7 + (longlong)param_4) = cVar33;
                  param_4 = (uint *******)((longlong)param_4 + 1);
                  if (-1 < cVar33) break;
                  bVar49 = pppppppppppuVar30 < pcVar28 + 10;
                  pppppppppppuVar30 = (uint ***********)((longlong)pppppppppppuVar30 + 1);
                } while (bVar49);
                if ((uint)local_b8 == 0) {
                  in_stack_fffffffffffffce8 = (char *)0x0;
                  param_3 = (char *)&local_2d7;
                  FUN_140048250((longlong)pcVar43,(uint)*(ushort *)(pcVar43 + 0x18),(uint *)param_3,
                                (longlong *)param_4,(uint *)0x0,
                                *(uint *)((longlong)pppppppppppuVar32 + 4),(uint *)&local_b8);
                }
                *(uint *)(*(longlong *)(pcVar43 + 0x50) + 8 + (ulonglong)(byte)pcVar43[9]) =
                     (uint)local_278[0] >> 0x18 | ((uint)local_278[0] & 0xff0000) >> 8 |
                     ((uint)local_278[0] & 0xff00) << 8 | (uint)local_278[0] << 0x18;
                ppppppppppuVar5 = pppppppppppuVar46[0xe];
                if ((*(byte *)((longlong)ppppppppppuVar5 + 0x34) & 0x20) == 0) {
                  FUN_1400208a0(ppppppppppuVar5);
                }
                else {
                  pppppppppuVar6 = ppppppppppuVar5[5];
                  *(int *)(pppppppppuVar6 + 0x13) = *(int *)(pppppppppuVar6 + 0x13) + -1;
                  ppppppppppuVar5[4] = (uint *********)pppppppppuVar6[0x15];
                  pppppppppuVar6[0x15] = (uint ********)ppppppppppuVar5;
                  param_3 = (char *)ppppppppppuVar5[1];
                  param_4 = *pppppppppuVar6[9];
                  (*(code *)param_4[0x12])
                            (pppppppppuVar6[9],
                             (ulonglong)(*(int *)(ppppppppppuVar5 + 6) - 1) *
                             (longlong)pppppppppuVar6[0x18]);
                }
                uVar42 = (ulonglong)(uint)local_b8;
                pppppppppppuVar46 = local_108;
              }
              else {
                uVar42 = uVar42 & 0xffffffff;
                ppppppppppuVar5 = pppppppppppuVar46[0xe];
                if ((*(byte *)((longlong)ppppppppppuVar5 + 0x34) & 0x20) == 0) {
                  FUN_1400208a0(ppppppppppuVar5);
                  goto LAB_1400487d9;
                }
                pppppppppuVar6 = ppppppppppuVar5[5];
                *(int *)(pppppppppuVar6 + 0x13) = *(int *)(pppppppppuVar6 + 0x13) + -1;
                ppppppppppuVar5[4] = (uint *********)pppppppppuVar6[0x15];
                pppppppppuVar6[0x15] = (uint ********)ppppppppppuVar5;
                param_3 = (char *)ppppppppppuVar5[1];
                param_4 = *pppppppppuVar6[9];
                (*(code *)param_4[0x12])
                          (pppppppppuVar6[9],
                           (ulonglong)(*(int *)(ppppppppppuVar5 + 6) - 1) *
                           (longlong)pppppppppuVar6[0x18]);
                pppppppppppuVar46 = local_108;
              }
            }
            else {
LAB_1400487d9:
              pppppppppppuVar46 = local_108;
            }
          }
          goto LAB_140049a20;
        }
        local_168 = FUN_1400298a0(*(int *)(*(longlong *)(param_1 + 0x20) + 0x34));
        param_3 = (char *)(ulonglong)(byte)param_1[3];
        local_158 = 0;
        local_154 = 0;
        local_258 = (uint ***********)0x0;
        pppppppppppuStack_250 = (uint ***********)0x0;
        local_248 = (uint ************)0x0;
        pppppppppppuStack_240 = (uint ***********)0x0;
        local_238[0] = (uint **********)0x0;
        local_238[1] = (uint **********)0x0;
        local_238[2] = (uint **********)0x0;
        local_238[3] = (uint **********)0x0;
        local_238[4] = (uint **********)0x0;
        uStack_210 = 0;
        local_208 = 0;
        uStack_200 = 0;
        local_1f8 = 0;
        if (local_168 != (undefined8 *)0x0) {
          uVar20 = (byte)param_1[3] & 1;
          local_d0 = (uint ***********)(ulonglong)uVar20;
          uVar38 = (uint)*(ushort *)(pcVar43 + 0x18) + (uint)(byte)pcVar43[0xc];
          local_d8 = 0;
          if (1 < uVar38) {
            if (uVar17 == 0) {
              local_d8 = 0;
            }
            else {
              if (uVar38 == uVar17) {
                uVar38 = (uVar17 + uVar20) - 2;
              }
              else {
                uVar38 = uVar17 - 1;
              }
              local_d8 = (ulonglong)uVar38;
            }
            uVar38 = 2 - uVar20;
          }
          local_1f0 = (uint ************)(ulonglong)uVar38;
          uVar20 = ((int)local_d8 - (uint)(byte)pcVar43[0xc]) + uVar38;
          if (uVar20 == *(ushort *)(pcVar43 + 0x18)) {
            local_1e0 = (uint *)(*(longlong *)(pcVar43 + 0x50) + (ulonglong)(byte)pcVar43[9] + 8);
          }
          else {
            local_1e0 = (uint *)(*(longlong *)(pcVar43 + 0x50) +
                                (ulonglong)
                                (CONCAT11(*(undefined1 *)
                                           (*(longlong *)(pcVar43 + 0x60) +
                                           (longlong)(int)uVar20 * 2),
                                          *(undefined1 *)
                                           (*(longlong *)(pcVar43 + 0x60) + 1 +
                                           (longlong)(int)uVar20 * 2)) & *(ushort *)(pcVar43 + 0x1a)
                                ));
          }
          local_90 = *(longlong **)(pcVar43 + 0x48);
          local_c4 = uVar38 + 1;
          uVar20 = *local_1e0;
          local_70 = (uint ***********)
                     CONCAT44(local_70._4_4_,
                              uVar20 >> 0x18 | (uVar20 & 0xff0000) >> 8 | (uVar20 & 0xff00) << 8 |
                              uVar20 << 0x18);
          pcVar45 = (char *)(ulonglong)(uVar38 * 8);
          local_88 = (longlong)(int)local_d8 - 1;
          iVar19 = 0;
          ppppppppppppuVar48 = local_1f0;
          local_2b8 = (ulonglong)uVar17;
          local_1d8 = local_1f0;
          local_118 = puVar47;
          local_108 = pppppppppppuVar46;
          local_79 = cVar33;
          do {
            param_3 = (char *)((longlong)local_148 + (longlong)pcVar45);
            in_stack_fffffffffffffce8 =
                 (char *)((ulonglong)in_stack_fffffffffffffce8 & 0xffffffff00000000);
            param_4 = (uint *******)0x0;
            uVar42 = FUN_1400464f0(local_90,(ulonglong)local_70 & 0xffffffff,(longlong *)param_3,0,0
                                  );
            local_5c[0]._0_4_ = (uint)uVar42;
            if ((uint)uVar42 != 0) {
              uVar42 = uVar42 & 0xffffffff;
              break;
            }
            pppppppppppuVar46 = local_148[(longlong)ppppppppppppuVar48];
            if ((*(int *)((longlong)pppppppppppuVar46 + 0x14) < 0) &&
               (local_5c[0]._0_4_ = FUN_140047f50((longlong)pppppppppppuVar46),
               (uint)local_5c[0] != 0)) {
              uVar42 = (ulonglong)(uint)local_5c[0];
              uVar20 = 0;
              FUN_1400d1de0((undefined1 (*) [16])local_148,0,(ulonglong)pcVar45);
              goto LAB_140049830;
            }
            iVar34 = iVar19 + (uint)*(ushort *)(pppppppppppuVar46 + 3);
            iVar19 = iVar34 + 4;
            ppppppppppppuVar44 = (uint ************)((longlong)ppppppppppppuVar48 + -1);
            if (ppppppppppppuVar48 == (uint ************)0x0) {
              local_124 = (uint)local_70;
              uVar38 = iVar34 + 7;
              uVar20 = uVar38 & 0x7ffffffc;
              local_248 = (uint ************)
                          FUN_140002c10((longlong)
                                        (int)(uVar20 * 10 + *(int *)((longlong)local_90 + 0x34)));
              if (local_248 == (uint ************)0x0) {
                uVar42 = 7;
                uVar20 = 0;
                goto LAB_140049865;
              }
              pppppppppppuStack_240 = (uint ***********)(local_248 + uVar20);
              local_1e8 = (longlong)pppppppppppuStack_240 + (ulonglong)uVar20 * 2;
              pppppppppppuStack_250 = local_148[0];
              local_5d = *(byte *)(local_148[0] + 1);
              local_150 = (ulonglong)*(byte *)(local_148[0] + 1) << 2;
              local_280 = local_148[0];
              local_88 = (ulonglong)*(byte *)((longlong)local_148[0] + 2);
              local_78 = (uint ************)(ulonglong)local_c4;
              local_100 = local_248 + -5;
              local_2a8 = local_248 + 2;
              local_a0 = local_248 + 3;
              local_2a0 = (ulonglong)(uVar38 >> 2 & 0x1fffffff);
              local_98 = local_248;
              local_2b0 = local_248 + local_2a0 * 5;
              uVar42 = 0;
              ppppppppppppuVar48 = (uint ************)0x0;
              iVar19 = 0;
              local_68 = pppppppppppuStack_240;
              goto LAB_140048e65;
            }
            if (pcVar43[0xc] == 0) {
              iVar34 = (int)ppppppppppppuVar48 + (int)local_88;
LAB_140048c6b:
              lVar41 = *(longlong *)(pcVar43 + 0x50);
              lVar26 = (longlong)(int)(iVar34 - (uint)(byte)pcVar43[0xc]);
              uVar42 = (ulonglong)
                       (CONCAT11(*(undefined1 *)(*(longlong *)(pcVar43 + 0x60) + lVar26 * 2),
                                 *(undefined1 *)(*(longlong *)(pcVar43 + 0x60) + 1 + lVar26 * 2)) &
                       *(ushort *)(pcVar43 + 0x1a));
              puVar47 = (undefined8 *)(lVar41 + uVar42);
              alStack_298[(longlong)ppppppppppppuVar44] = (longlong)puVar47;
              local_70 = (uint ***********)CONCAT44(local_70._4_4_,*(undefined4 *)(lVar41 + uVar42))
              ;
              uVar17 = (**(code **)(pcVar43 + 0x78))(pcVar43,puVar47);
              puVar15 = local_168;
              *(uint *)((longlong)&local_f8 + (longlong)ppppppppppppuVar44 * 4) = (uint)uVar17;
              if (((*(byte *)(local_90 + 5) & 0xc) != 0) &&
                 (iVar21 = (int)puVar47 - *(int *)(pcVar43 + 0x50),
                 (int)(iVar21 + (uint)uVar17) <= (int)local_90[7])) {
                FUN_1400d2d90((undefined8 *)((longlong)iVar21 + (longlong)local_168),puVar47,
                              (ulonglong)(uint)uVar17);
                pcVar43 = local_c0;
                alStack_298[(longlong)ppppppppppppuVar44] =
                     ((longlong)puVar47 - *(longlong *)(local_c0 + 0x50)) + (longlong)puVar15;
              }
              param_4 = (uint *******)local_5c;
              local_70 = (uint ***********)
                         CONCAT44(local_70._4_4_,
                                  (uint)local_70 >> 0x18 | ((uint)local_70 & 0xff0000) >> 8 |
                                  ((uint)local_70 & 0xff00) << 8 | (uint)local_70 << 0x18);
              FUN_140048120((longlong)pcVar43,iVar34 - (uint)(byte)pcVar43[0xc],(uint)uVar17,
                            (int *)param_4);
              uVar42 = (ulonglong)(uint)local_5c[0];
            }
            else {
              if ((int)ppppppppppppuVar48 + (int)local_88 != (uint)*(ushort *)(pcVar43 + 0x1c)) {
                iVar34 = (int)local_d8 + (int)ppppppppppppuVar44;
                goto LAB_140048c6b;
              }
              puVar9 = *(uint **)(pcVar43 + 0x28);
              alStack_298[(longlong)ppppppppppppuVar44] = (longlong)puVar9;
              uVar20 = *puVar9;
              local_70 = (uint ***********)
                         CONCAT44(local_70._4_4_,
                                  uVar20 >> 0x18 | (uVar20 & 0xff0000) >> 8 | (uVar20 & 0xff00) << 8
                                  | uVar20 << 0x18);
              uVar17 = (**(code **)(pcVar43 + 0x78))(pcVar43);
              *(uint *)((longlong)&local_f8 + (longlong)ppppppppppppuVar44 * 4) = (uint)uVar17;
              pcVar43[0xc] = '\0';
              uVar42 = 0;
            }
            pcVar45 = (char *)((longlong)pcVar45 + -8);
            ppppppppppppuVar48 = ppppppppppppuVar44;
          } while ((int)uVar42 == 0);
          pcVar45 = (char *)(((longlong)ppppppppppppuVar48 << 0x20) + 0x100000000 >> 0x1d);
          uVar20 = 0;
          FUN_1400d1de0((undefined1 (*) [16])local_148,0,(ulonglong)pcVar45);
          goto LAB_140049830;
        }
        uVar42 = 7;
        goto joined_r0x000140049979;
      }
      uVar42 = (ulonglong)*(uint *)(lVar26 + 0x30);
      if (*(uint *)(lVar26 + 0x30) == 0) {
        if (*(uint *)(lVar26 + 0xc0) < *(uint *)(lVar26 + 0xb8)) {
          uVar20 = FUN_14002c000(lVar41);
        }
        else {
          uVar20 = FUN_14002c390(lVar41,(ulonglong)*(uint *)(lVar26 + 0xb8),param_3,
                                 (longlong *)param_4);
        }
LAB_14004875e:
        uVar42 = (ulonglong)uVar20;
        if (uVar20 == 0) goto LAB_140048769;
      }
      goto LAB_140049a20;
    }
  }
  else {
    cVar33 = param_1[0x54];
    if (cVar33 != '\0') goto LAB_14004869d;
    for (pcVar43 = *(char **)(*(longlong *)(param_1 + 0x20) + 0x10); pcVar43 != (char *)0x0;
        pcVar43 = *(char **)(pcVar43 + 0x28)) {
      if (((pcVar43 != param_1) && (*pcVar43 == '\0')) &&
         (*(longlong *)(pcVar43 + 0x88) == *(longlong *)(param_1 + 0x88))) {
        uVar42 = 0xb;
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      0x1217b);
        goto LAB_14004aa52;
      }
    }
    local_258 = (uint ***********)0x0;
    local_1d0._0_4_ = 0;
    pppppppppppuVar30 = (uint ***********)pppppppppppuVar46[9];
    ppppppppppuVar5 = pppppppppppuVar46[0xe];
    pppppppppuVar6 = ppppppppppuVar5[5];
    if (((*(byte *)((longlong)ppppppppppuVar5 + 0x34) & 4) == 0) ||
       (*(uint *)(pppppppppuVar6 + 4) < *(uint *)(ppppppppppuVar5 + 6))) {
      uVar20 = *(uint *)(pppppppppuVar6 + 6);
      if (uVar20 == 0) {
        if (*(uint *)(pppppppppuVar6 + 0x18) < *(uint *)(pppppppppuVar6 + 0x17)) {
          uVar20 = FUN_14002c000((longlong)ppppppppppuVar5);
        }
        else {
          uVar20 = FUN_14002c390((longlong)ppppppppppuVar5,
                                 (ulonglong)*(uint *)(pppppppppuVar6 + 0x17),param_3,
                                 (longlong *)param_4);
        }
        goto LAB_1400488c8;
      }
LAB_14004aa47:
      uVar42 = (ulonglong)uVar20;
      param_1[0x98] = '\0';
      param_1[0x99] = '\0';
      param_1[0x9a] = '\0';
      param_1[0x9b] = '\0';
      param_1[0x9c] = '\0';
      param_1[0x9d] = '\0';
      param_1[0x9e] = '\0';
      param_1[0x9f] = '\0';
    }
    else {
      if (*(int *)(pppppppppuVar6 + 0x10) != 0) {
        uVar20 = FUN_1400225b0((longlong)ppppppppppuVar5);
LAB_1400488c8:
        if (uVar20 != 0) goto LAB_14004aa47;
      }
      param_4 = (uint *******)(ulonglong)*(uint *)((longlong)pppppppppppuVar46 + 4);
      in_stack_fffffffffffffce8 =
           (char *)((ulonglong)in_stack_fffffffffffffce8 & 0xffffffffffffff00);
      uVar42 = FUN_14002db10((longlong *)pppppppppppuVar30,(longlong *)&local_258,(uint *)&local_1d0
                             ,(longlong *)param_4,'\0');
      pppppppppppuVar32 = local_258;
      local_1b8._0_4_ = (uint)uVar42;
      uVar42 = uVar42 & 0xffffffff;
      if ((uint)local_1b8 == 0) {
        ppppppppppuVar5 = pppppppppppuVar46[9];
        ppppppppppuVar7 = pppppppppppuVar46[10];
        ppppppppppuVar8 = local_258[10];
        bVar4 = *(byte *)((longlong)pppppppppppuVar46 + 9);
        uVar20 = *(uint *)((longlong)local_258 + 4);
        uVar17 = *(ushort *)((longlong)ppppppppppuVar7 + (ulonglong)bVar4 + 5);
        uVar17 = uVar17 << 8 | uVar17 >> 8;
        local_118 = puVar47;
        local_70 = pppppppppppuVar30;
        FUN_1400d2d90((undefined8 *)((longlong)ppppppppppuVar8 + (ulonglong)uVar17),
                      (undefined8 *)((longlong)ppppppppppuVar7 + (ulonglong)uVar17),
                      (ulonglong)(*(int *)(ppppppppppuVar5 + 7) - (uint)uVar17));
        ppppppppppuVar29 = (uint **********)((longlong)ppppppppppuVar8 + 100);
        if (uVar20 != 1) {
          ppppppppppuVar29 = ppppppppppuVar8;
        }
        FUN_1400d2d90(ppppppppppuVar29,(undefined8 *)((longlong)ppppppppppuVar7 + (ulonglong)bVar4),
                      (ulonglong)*(ushort *)((longlong)pppppppppppuVar46 + 0x12) +
                      (ulonglong)*(ushort *)(pppppppppppuVar46 + 3) * 2);
        *(undefined1 *)pppppppppppuVar32 = 0;
        uVar25 = FUN_140028e20((undefined1 *)pppppppppppuVar32);
        uVar20 = (uint)uVar25;
        if (uVar20 == 0) {
          uVar20 = FUN_140047f50((longlong)pppppppppppuVar32);
          pppppppppppuVar30 = local_70;
          param_1 = local_110;
          if (uVar20 != 0) goto LAB_140048a3c;
          if (*(char *)((longlong)ppppppppppuVar5 + 0x21) == '\0') {
            uVar42 = 0;
            cVar33 = *(char *)((longlong)local_70 + 0x21);
            puVar47 = local_118;
            goto joined_r0x000140048a60;
          }
          uVar42 = FUN_14002f130((char *)pppppppppppuVar32);
          uVar42 = uVar42 & 0xffffffff;
        }
        else {
LAB_140048a3c:
          uVar42 = (ulonglong)uVar20;
          param_1 = local_110;
          pppppppppppuVar30 = local_70;
        }
        local_1b8._0_4_ = (uint)uVar42;
        cVar33 = *(char *)((longlong)pppppppppppuVar30 + 0x21);
        puVar47 = local_118;
      }
      else {
        cVar33 = *(char *)((longlong)pppppppppppuVar30 + 0x21);
      }
joined_r0x000140048a60:
      if (cVar33 != '\0') {
        param_4 = (uint *******)(ulonglong)*(uint *)((longlong)pppppppppppuVar46 + 4);
        in_stack_fffffffffffffce8 = (char *)&local_1b8;
        FUN_14002f2c0((longlong *)pppppppppppuVar30,(uint)local_1d0,'\x05',
                      *(uint *)((longlong)pppppppppppuVar46 + 4),(uint *)in_stack_fffffffffffffce8);
        uVar42 = (ulonglong)(uint)local_1b8;
      }
      if ((int)uVar42 == 0) {
        FUN_1400d2d90((undefined8 *)((longlong)pppppppppppuVar32 + 0x1c),
                      (undefined8 *)((longlong)pppppppppppuVar46 + 0x1c),
                      (ulonglong)((uint)*(byte *)((longlong)pppppppppppuVar46 + 0xc) * 2));
        param_3 = (char *)((ulonglong)*(byte *)((longlong)pppppppppppuVar46 + 0xc) << 3);
        FUN_1400d2d90(pppppppppppuVar32 + 5,pppppppppppuVar46 + 5,(ulonglong)param_3);
        *(undefined1 *)((longlong)pppppppppppuVar32 + 0xc) =
             *(undefined1 *)((longlong)pppppppppppuVar46 + 0xc);
        FUN_14002bce0((undefined1 *)pppppppppppuVar46,*(byte *)pppppppppppuVar32[10] & 0xfffffff7);
        *(uint *)((longlong)pppppppppppuVar46[10] +
                 (ulonglong)*(byte *)((longlong)pppppppppppuVar46 + 9) + 8) =
             (uint)local_1d0 >> 0x18 | ((uint)local_1d0 & 0xff0000) >> 8 |
             ((uint)local_1d0 & 0xff00) << 8 | (uint)local_1d0 << 0x18;
        *(uint ************)(param_1 + 0x98) = pppppppppppuVar32;
        param_1[0x54] = '\x01';
        param_1[0x56] = '\0';
        param_1[0x57] = '\0';
        param_1[0x58] = '\0';
        param_1[0x59] = '\0';
        *(uint ************)(param_1 + 0x90) = pppppppppppuVar46;
        uVar42 = 0;
        goto LAB_14004860a;
      }
      param_1[0x98] = '\0';
      param_1[0x99] = '\0';
      param_1[0x9a] = '\0';
      param_1[0x9b] = '\0';
      param_1[0x9c] = '\0';
      param_1[0x9d] = '\0';
      param_1[0x9e] = '\0';
      param_1[0x9f] = '\0';
      if (pppppppppppuVar32 != (uint ***********)0x0) {
        ppppppppppuVar5 = pppppppppppuVar32[0xe];
        if ((*(byte *)((longlong)ppppppppppuVar5 + 0x34) & 0x20) == 0) {
          FUN_1400208a0(ppppppppppuVar5);
        }
        else {
          pppppppppuVar6 = ppppppppppuVar5[5];
          *(int *)(pppppppppuVar6 + 0x13) = *(int *)(pppppppppuVar6 + 0x13) + -1;
          ppppppppppuVar5[4] = (uint *********)pppppppppuVar6[0x15];
          pppppppppuVar6[0x15] = (uint ********)ppppppppppuVar5;
          (*(code *)(*pppppppppuVar6[9])[0x12])
                    (pppppppppuVar6[9],
                     (ulonglong)(*(int *)(ppppppppppuVar5 + 6) - 1) * (longlong)pppppppppuVar6[0x18]
                     ,ppppppppppuVar5[1]);
        }
      }
    }
  }
  goto LAB_14004aa52;
LAB_140048e65:
  do {
    pppppppppppuVar46 = local_148[(longlong)ppppppppppppuVar48];
    ppppppppppuVar5 = pppppppppppuVar46[10];
    if (*(char *)ppppppppppuVar5 != *(char *)local_280[10]) {
      param_4 = (uint *******)0x11ee1;
      goto LAB_140049829;
    }
    local_160 = (ulonglong)*(ushort *)(pppppppppppuVar46 + 3);
    uVar17 = *(ushort *)((longlong)pppppppppppuVar46 + 0x1a);
    pcVar43 = (char *)((longlong)ppppppppppuVar5 +
                      (ulonglong)*(ushort *)((longlong)pppppppppppuVar46 + 0x12));
    uVar36 = (ulonglong)(int)uVar42;
    local_120 = ppppppppppppuVar48;
    FUN_1400d1de0((undefined1 (*) [16])((longlong)local_68 + uVar36 * 2),0,
                  (ulonglong)
                  (((uint)*(ushort *)(pppppppppppuVar46 + 3) +
                   (uint)*(byte *)((longlong)pppppppppppuVar46 + 0xc)) * 2));
    ppppppppppppuVar48 = local_120;
    bVar4 = *(byte *)((longlong)pppppppppppuVar46 + 0xc);
    uVar24 = (ulonglong)bVar4;
    if (uVar24 != 0) {
      uVar18 = *(ushort *)((longlong)pppppppppppuVar46 + 0x1c);
      if ((ushort)local_160 < uVar18) {
        param_4 = (uint *******)0x11ef9;
        goto LAB_140049829;
      }
      uVar38 = (uint)uVar18;
      uVar20 = (uint)bVar4;
      if (uVar38 == 0) {
        uVar42 = uVar36;
        if (3 < bVar4) goto LAB_140048f8b;
LAB_140048fa3:
        uVar31 = 0;
LAB_140048fa5:
        if ((bVar4 & 3) == 0) {
          uVar36 = uVar31;
        }
        else {
          lVar26 = 0x28;
          lVar41 = 0;
          do {
            *(undefined8 *)((longlong)local_98 + lVar26 + uVar42 * 8 + -0x28) =
                 *(undefined8 *)((longlong)pppppppppppuVar46 + lVar26 + uVar31 * 8);
            lVar41 = lVar41 + -1;
            lVar26 = lVar26 + 8;
          } while (-lVar41 != (uVar24 & 3));
          uVar42 = uVar42 - lVar41;
          uVar36 = uVar31 - lVar41;
        }
        if ((int)uVar31 - uVar20 < 0xfffffffd) {
          lVar41 = 0;
          do {
            local_a0[uVar42 + lVar41 + -3] =
                 (uint ***********)pppppppppppuVar46[uVar36 + lVar41 + 5];
            local_a0[uVar42 + lVar41 + -2] =
                 (uint ***********)pppppppppppuVar46[uVar36 + lVar41 + 6];
            local_a0[uVar42 + lVar41 + -1] =
                 (uint ***********)pppppppppppuVar46[uVar36 + lVar41 + 7];
            local_a0[uVar42 + lVar41] = (uint ***********)pppppppppppuVar46[uVar36 + lVar41 + 8];
            lVar41 = lVar41 + 4;
          } while (uVar24 - uVar36 != lVar41);
          uVar42 = uVar42 + lVar41;
        }
      }
      else {
        if (uVar38 == 1) {
LAB_140048f49:
          local_98[uVar36] =
               (uint ***********)
               ((longlong)ppppppppppuVar5 + (ulonglong)(uVar17 & CONCAT11(*pcVar43,pcVar43[1])));
          pcVar43 = pcVar43 + 2;
          uVar36 = uVar36 + 1;
        }
        else {
          uVar38 = uVar38 & 0xfffffffe;
          do {
            local_98[uVar36] =
                 (uint ***********)
                 ((longlong)ppppppppppuVar5 + (ulonglong)(CONCAT11(*pcVar43,pcVar43[1]) & uVar17));
            local_98[uVar36 + 1] =
                 (uint ***********)
                 ((longlong)ppppppppppuVar5 + (ulonglong)(CONCAT11(pcVar43[2],pcVar43[3]) & uVar17))
            ;
            pcVar43 = pcVar43 + 4;
            uVar36 = uVar36 + 2;
            uVar38 = uVar38 - 2;
          } while (uVar38 != 0);
          if ((uVar18 & 1) != 0) goto LAB_140048f49;
        }
        uVar36 = (ulonglong)(int)uVar36;
        uVar42 = uVar36;
        if (bVar4 < 4) goto LAB_140048fa3;
LAB_140048f8b:
        uVar42 = uVar36;
        if ((longlong)local_100 + (uVar36 * 8 - (longlong)pppppppppppuVar46) < 0x20)
        goto LAB_140048fa3;
        uVar31 = (ulonglong)(uVar20 & 0xfffffffc);
        uVar42 = uVar36 + uVar31;
        uVar39 = 0;
        do {
          puVar1 = (undefined4 *)((longlong)pppppppppppuVar46 + uVar39 + 0x28);
          uVar10 = puVar1[1];
          uVar11 = puVar1[2];
          uVar12 = puVar1[3];
          puVar47 = (undefined8 *)((longlong)pppppppppppuVar46 + uVar39 + 0x38);
          uVar25 = *puVar47;
          uVar13 = puVar47[1];
          puVar2 = (undefined4 *)((longlong)local_2a8 + uVar39 + uVar36 * 8 + -0x10);
          *puVar2 = *puVar1;
          puVar2[1] = uVar10;
          puVar2[2] = uVar11;
          puVar2[3] = uVar12;
          puVar47 = (undefined8 *)((longlong)local_2a8 + uVar39 + uVar36 * 8);
          *puVar47 = uVar25;
          puVar47[1] = uVar13;
          uVar39 = uVar39 + 0x20;
        } while (((uint)bVar4 * 8 & 0xffffffe0) != uVar39);
        if ((uVar20 & 0xfffffffc) != uVar20) goto LAB_140048fa5;
      }
      local_258 = (uint ***********)CONCAT44(local_258._4_4_,(int)uVar42);
      uVar42 = uVar42 & 0xffffffff;
    }
    pcVar45 = (char *)((longlong)ppppppppppuVar5 +
                      (ulonglong)*(ushort *)(pppppppppppuVar46 + 3) * 2 +
                      (ulonglong)*(ushort *)((longlong)pppppppppppuVar46 + 0x12));
    if (pcVar43 < pcVar45) {
      iVar34 = (int)uVar42;
      lVar41 = 0;
      do {
        *(char **)((longlong)local_98 + lVar41 * 4 + (longlong)iVar34 * 8) =
             (char *)((longlong)ppppppppppuVar5 +
                     (ulonglong)(CONCAT11(pcVar43[lVar41],pcVar43[lVar41 + 1]) & uVar17));
        uVar20 = (int)uVar42 + 1;
        uVar42 = (ulonglong)uVar20;
        local_258 = (uint ***********)CONCAT44(local_258._4_4_,uVar20);
        lVar26 = lVar41 + 2;
        lVar41 = lVar41 + 2;
      } while (pcVar43 + lVar26 < pcVar45);
    }
    iVar34 = (int)uVar42;
    *(int *)((longlong)local_278 + (longlong)local_120 * 4) = iVar34;
    pcVar43 = local_c0;
    if ((ppppppppppppuVar48 < local_1f0) && ((char)local_88 == '\0')) {
      uVar20 = *(uint *)((longlong)&local_f8 + (longlong)ppppppppppppuVar48 * 4);
      uVar38 = uVar20 & 0xffff;
      lVar41 = (longlong)iVar34;
      *(short *)((longlong)local_68 + lVar41 * 2) = (short)uVar20;
      puVar47 = (undefined8 *)(local_1e8 + (longlong)iVar19);
      iVar19 = iVar19 + uVar38;
      FUN_1400d2d90(puVar47,(undefined8 *)alStack_298[(longlong)ppppppppppppuVar48],
                    (ulonglong)uVar38);
      pppppppppppuVar32 = (uint ***********)((longlong)puVar47 + local_150);
      local_98[lVar41] = pppppppppppuVar32;
      uVar17 = *(short *)((longlong)local_68 + lVar41 * 2) - (short)local_150;
      *(ushort *)((longlong)local_68 + lVar41 * 2) = uVar17;
      if (*(char *)(pppppppppppuVar46 + 1) == '\0') {
        *(undefined4 *)pppppppppppuVar32 = *(undefined4 *)(pppppppppppuVar46[10] + 1);
      }
      else if (uVar17 < 4) {
        puVar27 = (undefined1 *)((longlong)iVar19 + (longlong)local_2b0);
        do {
          *puVar27 = 0;
          uVar17 = *(short *)((longlong)local_68 + lVar41 * 2) + 1;
          *(ushort *)((longlong)local_68 + lVar41 * 2) = uVar17;
          puVar27 = puVar27 + 1;
          iVar19 = iVar19 + 1;
        } while (uVar17 < 4);
      }
      uVar42 = (ulonglong)(iVar34 + 1U);
      local_258 = (uint ***********)CONCAT44(local_258._4_4_,iVar34 + 1U);
    }
    ppppppppppppuVar48 = (uint ************)((longlong)ppppppppppppuVar48 + 1);
  } while (ppppppppppppuVar48 != local_78);
  local_1e8 = local_150 & 0xffff;
  local_120 = (uint ************)
              CONCAT44(local_120._4_4_,(int)local_90[7] + (uint)(ushort)local_150 + -0xc);
  iVar19 = 0;
  ppppppppppppuVar48 = (uint ************)0x0;
  do {
    pppppppppppuVar46 = local_148[(longlong)ppppppppppppuVar48];
    lVar41 = (longlong)iVar19;
    local_238[lVar41] = pppppppppppuVar46[0xb];
    iVar34 = *(int *)((longlong)local_278 + (longlong)ppppppppppppuVar48 * 4);
    *(int *)((longlong)local_238 + lVar41 * 4 + 0x30) = iVar34;
    iVar21 = 0;
    if (iVar19 != 0) {
      iVar21 = iVar19 - (uint)(iVar34 == (&iStack_20c)[lVar41]);
    }
    if ((int)local_88 == 0) {
      lVar41 = (longlong)iVar21;
      iVar21 = iVar21 + 1;
      local_238[lVar41 + 1] = *(uint ***********)(pcVar43 + 0x58);
      *(int *)((longlong)&local_208 + lVar41 * 4 + 4) = iVar34 + 1;
    }
    iVar19 = (int)local_120 - *(int *)((longlong)pppppppppppuVar46 + 0x14);
    *(int *)((longlong)&local_f8 + (longlong)ppppppppppppuVar48 * 4) = iVar19;
    if (*(char *)((longlong)pppppppppppuVar46 + 0xc) != '\0') {
      uVar42 = 0;
      do {
        uVar17 = (*(code *)pppppppppppuVar46[0xf])(pppppppppppuVar46,pppppppppppuVar46[uVar42 + 5]);
        iVar19 = iVar19 + (uint)uVar17 + 2;
        *(int *)((longlong)&local_f8 + (longlong)ppppppppppppuVar48 * 4) = iVar19;
        uVar42 = uVar42 + 1;
      } while (uVar42 < *(byte *)((longlong)pppppppppppuVar46 + 0xc));
    }
    *(int *)((longlong)local_5c + ((longlong)ppppppppppppuVar48 - 0x17U) * 4) = iVar34;
    ppppppppppppuVar48 = (uint ************)((longlong)ppppppppppppuVar48 + 1);
    iVar19 = iVar21 + 1;
  } while (ppppppppppppuVar48 != local_78);
  local_160 = (longlong)(int)local_258;
  uVar42 = 0;
  ppppppppppppuVar48 = (uint ************)(ulonglong)local_c4;
  local_78 = (uint ************)CONCAT44(local_78._4_4_,(int)local_258);
  local_150 = -(longlong)(int)local_258;
  pppppppppppuVar46 = local_68;
  iVar19 = (int)local_258;
  do {
    iVar34 = *(int *)((longlong)&local_f8 + uVar42 * 4);
    if ((int)local_120 < iVar34) {
      do {
        if ((longlong)(int)ppppppppppppuVar48 <= (longlong)(uVar42 + 1)) {
          if (3 < uVar42) {
            *(int *)((longlong)&local_f8 + uVar42 * 4) = iVar34;
            param_4 = (uint *******)0x11f5e;
            goto LAB_140049829;
          }
          *(undefined4 *)((longlong)&local_f8 + uVar42 * 4 + 4) = 0;
          *(int *)((longlong)local_5c + (uVar42 - 0x16) * 4) = iVar19;
          ppppppppppppuVar48 = (uint ************)(ulonglong)((int)uVar42 + 2);
        }
        iVar21 = *(int *)((longlong)local_5c + (uVar42 - 0x17) * 4);
        lVar41 = (longlong)iVar21;
        uVar24 = lVar41 - 1;
        uVar17 = *(ushort *)((longlong)pppppppppppuVar46 + lVar41 * 2 + -2);
        if (uVar17 == 0) {
          uVar17 = FUN_14004c010((longlong)&local_258,(int)uVar24);
          pppppppppppuVar46 = local_68;
          iVar19 = (int)local_78;
        }
        iVar22 = uVar17 + 2;
        if (((int)local_88 == 0) && (iVar22 = 0, iVar21 < iVar19)) {
          uVar18 = *(ushort *)((longlong)pppppppppppuVar46 + lVar41 * 2);
          if (uVar18 == 0) {
            uVar18 = FUN_14004c010((longlong)&local_258,iVar21);
            pppppppppppuVar46 = local_68;
            iVar19 = (int)local_78;
          }
          iVar22 = uVar18 + 2;
        }
        piVar3 = (int *)((longlong)&local_f8 + uVar42 * 4 + 4);
        *piVar3 = *piVar3 + iVar22;
        iVar34 = iVar34 - (uVar17 + 2);
        *(int *)((longlong)local_5c + (uVar42 - 0x17) * 4) = (int)uVar24;
      } while ((int)local_120 < iVar34);
    }
    else {
      uVar24 = (ulonglong)*(uint *)((longlong)local_5c + (uVar42 - 0x17) * 4);
    }
    uVar31 = local_150;
    uVar36 = local_160;
    *(int *)((longlong)&local_f8 + uVar42 * 4) = iVar34;
    if ((int)uVar24 < iVar19) {
      lVar41 = (longlong)(int)uVar24;
      do {
        lVar41 = lVar41 + 1;
        uVar17 = *(ushort *)((longlong)pppppppppppuVar46 + lVar41 * 2 + -2);
        iVar21 = (int)uVar24;
        if (uVar17 == 0) {
          uVar17 = FUN_14004c010((longlong)&local_258,iVar21);
          pppppppppppuVar46 = local_68;
          iVar19 = (int)local_78;
        }
        uVar20 = (uint)uVar17;
        iVar34 = iVar34 + uVar20 + 2;
        if ((int)local_120 < iVar34) {
          if (uVar42 == 0) {
            iVar34 = 0;
          }
          else {
            iVar34 = *(int *)((longlong)local_5c + (uVar42 - 0x18) * 4);
          }
          if (iVar34 < iVar21) goto LAB_1400495f1;
          param_4 = (uint *******)0x11f7f;
          goto LAB_140049829;
        }
        uVar38 = iVar21 + 1;
        uVar24 = (ulonglong)uVar38;
        *(int *)((longlong)&local_f8 + uVar42 * 4) = iVar34;
        *(uint *)((longlong)local_5c + (uVar42 - 0x17) * 4) = uVar38;
        if ((int)local_88 == 0) {
          iVar21 = 0;
          if (lVar41 < (longlong)uVar36) {
            uVar17 = *(ushort *)((longlong)pppppppppppuVar46 + lVar41 * 2);
            if (uVar17 == 0) {
              uVar17 = FUN_14004c010((longlong)&local_258,uVar38);
              pppppppppppuVar46 = local_68;
              iVar19 = (int)local_78;
            }
            uVar20 = (uint)uVar17;
            goto LAB_140049514;
          }
        }
        else {
LAB_140049514:
          iVar21 = uVar20 + 2;
        }
        piVar3 = (int *)((longlong)&local_f8 + uVar42 * 4 + 4);
        *piVar3 = *piVar3 - iVar21;
      } while (lVar41 + uVar31 != 0);
    }
    ppppppppppppuVar48 = (uint ************)(uVar42 + 1 & 0xffffffff);
LAB_1400495f1:
    ppppppppppppuVar44 = local_98;
    uVar42 = uVar42 + 1;
  } while ((longlong)uVar42 < (longlong)(int)ppppppppppppuVar48);
  local_150 = (ulonglong)((int)ppppppppppppuVar48 - 1);
  lVar41 = local_2a0 * 0x20 - (ulonglong)(uint)((int)local_88 * 2);
  local_a0 = ppppppppppppuVar48;
  local_100 = ppppppppppppuVar48;
  uVar42 = local_150;
  do {
    pcVar43 = local_c0;
    param_4 = (uint *******)&local_1b8;
    if ((int)uVar42 < 1) {
      local_68 = (uint ***********)CONCAT44(local_68._4_4_,(uint)*(byte *)local_280[10]);
      if ((int)local_a0 < 1) {
        ppppppppppppuVar48 = (uint ************)0x0;
        goto LAB_140049fd2;
      }
      uVar20 = (int)local_2b8 - (int)local_d8;
      ppppppppppppuVar48 = (uint ************)0x0;
      pcVar45 = (char *)local_d0;
      goto LAB_140049dd3;
    }
    iVar19 = *(int *)((longlong)&local_100 + uVar42 * 4 + 4);
    iVar34 = *(int *)((longlong)&local_f8 + uVar42 * 4);
    iVar21 = *(int *)((longlong)local_5c + (uVar42 - 0x18) * 4);
    lVar26 = (longlong)iVar21 - local_88;
    if (*(short *)((longlong)local_68 + lVar26 * 2) == 0) {
      FUN_14004c010((longlong)&local_258,(int)lVar26);
    }
    local_160 = uVar42;
    local_98 = (uint ************)(ulonglong)((uint)(uVar42 == local_150) * 2 - 2);
    lVar26 = (longlong)iVar21 + 1;
    pppppppppppuVar46 = local_68;
    pppppppppppuVar32 = local_d0;
    do {
      iVar22 = iVar21 + -1;
      if (*(short *)((longlong)pppppppppppuVar46 + lVar26 * 2 + -4) == 0) {
        FUN_14004c010((longlong)&local_258,iVar22);
        pppppppppppuVar46 = local_68;
        pppppppppppuVar32 = local_d0;
        if (iVar34 == 0) goto LAB_1400496f0;
LAB_14004974e:
        if ((char)pppppppppppuVar32 != '\0') break;
        iVar23 = (uint)*(ushort *)((longlong)ppppppppppppuVar44 + lVar26 * 2 + lVar41 + -2) + iVar34
                 + 2;
        uVar20 = (uint)*(ushort *)((longlong)pppppppppppuVar46 + lVar26 * 2 + -4);
        pppppppppppuVar46 = local_68;
        if ((int)(((int)local_98 + iVar19) - uVar20) < iVar23) break;
      }
      else {
        if (iVar34 != 0) goto LAB_14004974e;
LAB_1400496f0:
        uVar20 = (uint)*(ushort *)((longlong)pppppppppppuVar46 + lVar26 * 2 + -4);
        iVar23 = *(ushort *)((longlong)ppppppppppppuVar44 + lVar26 * 2 + lVar41 + -2) + 2;
      }
      iVar19 = (iVar19 - uVar20) + -2;
      *(int *)((longlong)local_5c + (uVar42 - 0x18) * 4) = iVar22;
      lVar26 = lVar26 + -1;
      iVar34 = iVar23;
      iVar21 = iVar22;
    } while (1 < lVar26);
    *(int *)((longlong)&local_f8 + local_160 * 4) = iVar34;
    *(int *)((longlong)&local_f8 + (uVar42 - 1) * 4) = iVar19;
    iVar19 = 0;
    if (local_160 != 1) {
      iVar19 = *(int *)((longlong)local_5c + (local_160 - 0x19) * 4);
    }
    uVar42 = uVar42 - 1;
  } while (iVar19 < iVar21);
  param_4 = (uint *******)0x11fa9;
LAB_140049829:
  in_stack_fffffffffffffce8 = "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a";
  uVar42 = 0xb;
  pcVar45 = "database corruption";
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,param_4);
  uVar20 = 0;
  goto LAB_140049830;
LAB_140049dd3:
  do {
    plVar16 = local_90;
    if (local_1f0 < ppppppppppppuVar48) {
      param_4 = (uint *******)0x1;
      if ((char)pcVar45 == '\0') {
        param_4 = (uint *******)(ulonglong)local_124;
      }
      in_stack_fffffffffffffce8 =
           (char *)((ulonglong)in_stack_fffffffffffffce8 & 0xffffffffffffff00);
      pcVar45 = (char *)&local_124;
      uVar42 = FUN_14002db10(local_90,&local_1d0,(uint *)pcVar45,(longlong *)param_4,'\0');
      uVar38 = (uint)uVar42;
      local_5c[0]._0_4_ = uVar38;
      if (uVar38 != 0) goto LAB_14004a688;
      puVar27 = (undefined1 *)CONCAT44(local_1d0._4_4_,(uint)local_1d0);
      FUN_14002bce0(puVar27,(uint)local_68);
      (&uStack_188)[(longlong)ppppppppppppuVar48 - 6] = puVar27;
      *(int *)((longlong)local_278 + (longlong)ppppppppppppuVar48 * 4) = (int)local_78;
      pcVar45 = (char *)local_d0;
      if (*(char *)((longlong)plVar16 + 0x21) != '\0') {
        param_4 = (uint *******)(ulonglong)*(uint *)(pcVar43 + 4);
        in_stack_fffffffffffffce8 = (char *)local_5c;
        FUN_14002f2c0(local_90,*(int *)(puVar27 + 4),'\x05',*(uint *)(pcVar43 + 4),(uint *)local_5c)
        ;
        uVar42 = (ulonglong)(uint)local_5c[0];
        pcVar45 = (char *)local_d0;
        goto LAB_140049db9;
      }
    }
    else {
      pppppppppppuVar46 = local_148[(longlong)ppppppppppppuVar48];
      (&uStack_188)[(longlong)ppppppppppppuVar48 - 6] = pppppppppppuVar46;
      local_148[(longlong)ppppppppppppuVar48] = (uint ***********)0x0;
      ppppppppppuVar5 = pppppppppppuVar46[0xe];
      pppppppppuVar6 = ppppppppppuVar5[5];
      if (((*(byte *)((longlong)ppppppppppuVar5 + 0x34) & 4) == 0) ||
         (*(uint *)(pppppppppuVar6 + 4) < *(uint *)(ppppppppppuVar5 + 6))) {
        uVar42 = (ulonglong)*(uint *)(pppppppppuVar6 + 6);
        if (*(uint *)(pppppppppuVar6 + 6) == 0) {
          if (*(uint *)(pppppppppuVar6 + 0x18) < *(uint *)(pppppppppuVar6 + 0x17)) {
            uVar38 = FUN_14002c000((longlong)ppppppppppuVar5);
          }
          else {
            uVar38 = FUN_14002c390((longlong)ppppppppppuVar5,
                                   (ulonglong)*(uint *)(pppppppppuVar6 + 0x17),pcVar45,
                                   (longlong *)param_4);
          }
          uVar42 = (ulonglong)uVar38;
          pcVar45 = (char *)local_d0;
        }
      }
      else if (*(int *)(pppppppppuVar6 + 0x10) == 0) {
        uVar42 = 0;
      }
      else {
        uVar38 = FUN_1400225b0((longlong)ppppppppppuVar5);
        uVar42 = (ulonglong)uVar38;
        pcVar45 = (char *)local_d0;
      }
      local_5c[0]._0_4_ = (uint)uVar42;
      if ((((uint ************)(ulonglong)uVar20 == ppppppppppppuVar48) + 1 !=
           (int)*(short *)((longlong)pppppppppppuVar46[0xe] + 0x36)) && ((uint)uVar42 == 0)) {
        uVar20 = (int)ppppppppppppuVar48 + 1;
        in_stack_fffffffffffffce8 =
             "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a";
        pcVar45 = "database corruption";
        param_4 = (uint *******)0x11fca;
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      0x11fca);
        uVar42 = 0xb;
        goto LAB_140049830;
      }
LAB_140049db9:
      if ((int)uVar42 != 0) {
        uVar20 = (int)ppppppppppppuVar48 + 1;
        goto LAB_140049830;
      }
    }
    ppppppppppppuVar48 = (uint ************)((longlong)ppppppppppppuVar48 + 1);
  } while (local_100 != ppppppppppppuVar48);
  ppppppppppppuVar48 = (uint ************)0x0;
  do {
    lVar41 = (&uStack_188)[(longlong)ppppppppppppuVar48 - 6];
    uVar20 = *(uint *)(lVar41 + 4);
    auStack_2f8[(longlong)ppppppppppppuVar48] = uVar20;
    *(uint *)((longlong)&uStack_188 + (longlong)ppppppppppppuVar48 * 4) = uVar20;
    auStack_2ca[(longlong)ppppppppppppuVar48] = *(undefined2 *)(*(longlong *)(lVar41 + 0x70) + 0x34)
    ;
    if (ppppppppppppuVar48 != (uint ************)0x0) {
      ppppppppppppuVar44 = (uint ************)0x0;
      do {
        if (auStack_2f8[(longlong)ppppppppppppuVar44] == uVar20) {
          in_stack_fffffffffffffce8 =
               "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a";
          uVar42 = 0xb;
          pcVar45 = "database corruption";
          param_4 = (uint *******)0x11ff8;
          FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                        0x11ff8);
          uVar20 = (uint)local_100;
          goto LAB_140049830;
        }
        ppppppppppppuVar44 = (uint ************)((longlong)ppppppppppppuVar44 + 1);
      } while (ppppppppppppuVar48 != ppppppppppppuVar44);
    }
    ppppppppppppuVar48 = (uint ************)((longlong)ppppppppppppuVar48 + 1);
  } while (ppppppppppppuVar48 != local_100);
  uVar42 = (longlong)local_100 - 1;
  uVar24 = (ulonglong)((uint)uVar42 & 3);
  iVar19 = (int)local_a0;
  ppppppppppppuVar48 = (uint ************)0x0;
  do {
    ppppppppppppuVar44 = (uint ************)0x0;
    if ((int)local_a0 != 1) {
      ppppppppppppuVar44 = (uint ************)0x0;
      uVar20 = 0;
      uVar36 = 1;
      if (2 < iVar19 - 2U) {
        uVar31 = 0;
        do {
          iVar34 = (int)uVar36;
          if (*(uint *)((longlong)&uStack_188 + uVar36 * 4) <
              *(uint *)((longlong)&uStack_188 + (longlong)ppppppppppppuVar44 * 4)) {
            ppppppppppppuVar44 = (uint ************)(uVar36 & 0xffffffff);
          }
          ppppppppppppuVar40 = (uint ************)(ulonglong)(iVar34 + 1);
          if (*(uint *)((longlong)&uStack_188 + (longlong)ppppppppppppuVar44 * 4) <=
              *(uint *)((longlong)&uStack_188 + (uVar36 + 1) * 4)) {
            ppppppppppppuVar40 = ppppppppppppuVar44;
          }
          ppppppppppppuVar37 = (uint ************)(ulonglong)(iVar34 + 2);
          if (*(uint *)((longlong)&uStack_188 + (longlong)ppppppppppppuVar40 * 4) <=
              *(uint *)((longlong)&uStack_188 + (uVar36 + 2) * 4)) {
            ppppppppppppuVar37 = ppppppppppppuVar40;
          }
          ppppppppppppuVar44 = (uint ************)(ulonglong)(iVar34 + 3);
          if (*(uint *)((longlong)&uStack_188 + (longlong)ppppppppppppuVar37 * 4) <=
              *(uint *)((longlong)&uStack_188 + (uVar36 + 3) * 4)) {
            ppppppppppppuVar44 = ppppppppppppuVar37;
          }
          uVar20 = (uint)ppppppppppppuVar44;
          uVar36 = uVar36 + 4;
          uVar31 = uVar31 + 4;
        } while (uVar31 != (uVar42 & 0xfffffffffffffffc));
        if (uVar24 == 0) goto LAB_14004a8f1;
      }
      uVar31 = uVar24;
      do {
        uVar38 = (uint)uVar36;
        if (*(uint *)((longlong)&uStack_188 + (ulonglong)uVar20 * 4) <=
            *(uint *)((longlong)&uStack_188 + uVar36 * 4)) {
          uVar38 = uVar20;
        }
        ppppppppppppuVar44 = (uint ************)(ulonglong)uVar38;
        uVar36 = uVar36 + 1;
        uVar31 = uVar31 - 1;
        uVar20 = uVar38;
      } while (uVar31 != 0);
    }
LAB_14004a8f1:
    local_70 = (uint ***********)
               CONCAT44(local_70._4_4_,
                        *(undefined4 *)((longlong)&uStack_188 + (longlong)ppppppppppppuVar44 * 4));
    *(undefined4 *)((longlong)&uStack_188 + (longlong)ppppppppppppuVar44 * 4) = 0xffffffff;
    if (ppppppppppppuVar48 != ppppppppppppuVar44) {
      if (ppppppppppppuVar48 < ppppppppppppuVar44) {
        FUN_14004ba50(*(undefined8 **)((&uStack_188)[(longlong)ppppppppppppuVar44 - 6] + 0x70),
                      (int)ppppppppppppuVar44 + (int)local_90[8] + 1,0);
      }
      lVar41 = (&uStack_188)[(longlong)ppppppppppppuVar48 + -6];
      uVar10 = (uint)local_70;
      FUN_14004ba50(*(undefined8 **)(lVar41 + 0x70),(uint)local_70,
                    auStack_2ca[(longlong)ppppppppppppuVar44]);
      *(undefined4 *)(lVar41 + 4) = uVar10;
    }
    ppppppppppppuVar48 = (uint ************)((longlong)ppppppppppppuVar48 + 1);
  } while (ppppppppppppuVar48 != local_100);
  ppppppppppppuVar48 = (uint ************)((ulonglong)local_a0 & 0xffffffff);
LAB_140049fd2:
  local_124 = (uint)local_70;
  uVar20 = (uint)ppppppppppppuVar48;
  lVar41 = (&uStack_188)[(longlong)(int)uVar20 + -7];
  uVar38 = *(uint *)(lVar41 + 4);
  *local_1e0 = uVar38 >> 0x18 | (uVar38 & 0xff0000) >> 8 | (uVar38 & 0xff00) << 8 | uVar38 << 0x18;
  if ((((ulonglong)local_68 & 8) == 0) && (local_c4 != uVar20)) {
    ppppppppppppuVar44 = local_148;
    if ((int)local_c4 < (int)uVar20) {
      ppppppppppppuVar44 = (uint ************)&local_1b8;
    }
    *(undefined4 *)(*(longlong *)(lVar41 + 0x50) + 8) =
         *(undefined4 *)(ppppppppppppuVar44[(longlong)local_1f0][10] + 1);
  }
  iVar19 = (int)local_78;
  if (0 < (int)local_78 && *(char *)((longlong)local_90 + 0x21) != '\0') {
    uVar38 = (uint)((int)local_88 == 0);
    ppppppppppppuVar44 = (uint ************)CONCAT44(local_1b8._4_4_,(uint)local_1b8);
    uVar24 = (ulonglong)
             ((uint)*(ushort *)(ppppppppppppuVar44 + 3) +
             (uint)*(byte *)((longlong)ppppppppppppuVar44 + 0xc));
    uVar36 = 0;
    iVar34 = 0;
    local_70 = (uint ***********)((ulonglong)local_70 & 0xffffffff00000000);
    local_98 = (uint ************)CONCAT44(local_98._4_4_,(uint)((int)local_88 == 0));
    ppppppppppppuVar40 = ppppppppppppuVar44;
    do {
      param_4 = (uint *******)&local_1b8;
      pcVar45 = (char *)local_148;
      if (uVar36 == uVar24) {
        lVar41 = (longlong)iVar34;
        do {
          lVar41 = lVar41 + 1;
          pppppppppppuVar46 = (uint ***********)pcVar45;
          if (lVar41 < (longlong)ppppppppppppuVar48) {
            pppppppppppuVar46 = (uint ***********)param_4;
          }
          ppppppppppppuVar44 = (uint ************)pppppppppppuVar46[lVar41];
          uVar24 = (ulonglong)
                   ((int)uVar24 + uVar38 + (uint)*(ushort *)(ppppppppppppuVar44 + 3) +
                   (uint)*(byte *)((longlong)ppppppppppppuVar44 + 0xc));
          iVar34 = iVar34 + 1;
        } while (uVar36 == uVar24);
      }
      pppppppppppuVar46 = local_248[uVar36];
      lVar41 = (longlong)(int)(uint)local_70;
      if (uVar36 == *(uint *)((longlong)local_5c + (lVar41 + -0x17) * 4)) {
        local_70 = (uint ***********)CONCAT44(local_70._4_4_,(uint)local_70 + 1);
        ppppppppppppuVar40 = (uint ************)(&uStack_188)[lVar41 + -5];
        if ((int)local_88 != 0) goto LAB_14004a204;
      }
      else {
LAB_14004a204:
        if (((iVar34 < (int)uVar20) &&
            (*(uint *)((longlong)ppppppppppppuVar40 + 4) == auStack_2f8[iVar34])) &&
           (ppppppppppppuVar44[10] <= pppppppppppuVar46)) {
          if (pppppppppppuVar46 < ppppppppppppuVar44[0xb]) goto LAB_14004a178;
        }
        if (local_5d == 0) {
          uVar38 = *(uint *)pppppppppppuVar46;
          param_4 = (uint *******)(ulonglong)*(uint *)((longlong)ppppppppppppuVar40 + 4);
          in_stack_fffffffffffffce8 = (char *)local_5c;
          pcVar45 = (char *)CONCAT71((int7)((ulonglong)pcVar45 >> 8),5);
          local_78 = ppppppppppppuVar40;
          local_68 = pppppppppppuVar46;
          FUN_14002f2c0(local_90,uVar38 >> 0x18 | (uVar38 & 0xff0000) >> 8 | (uVar38 & 0xff00) << 8
                                 | uVar38 << 0x18,'\x05',*(uint *)((longlong)ppppppppppppuVar40 + 4)
                        ,(uint *)in_stack_fffffffffffffce8);
          pppppppppppuVar46 = local_68;
          ppppppppppppuVar40 = local_78;
        }
        uVar17 = *(ushort *)((longlong)pppppppppppuStack_240 + uVar36 * 2);
        if (uVar17 == 0) {
          local_68 = pppppppppppuVar46;
          uVar17 = FUN_14004c010((longlong)&local_258,(int)uVar36);
          pppppppppppuVar46 = local_68;
        }
        if ((*(ushort *)(ppppppppppppuVar40 + 2) < uVar17) && ((uint)local_5c[0] == 0)) {
          pcVar45 = (char *)&local_1d0;
          local_78 = ppppppppppppuVar40;
          (*(code *)ppppppppppppuVar40[0x10])(ppppppppppppuVar40);
          ppppppppppppuVar40 = local_78;
          if (local_1bc < local_1c0) {
            if ((ppppppppppppuVar44[0xb] < pppppppppppuVar46) ||
               ((uint ***********)((ulonglong)local_1bc + (longlong)pppppppppppuVar46) <=
                ppppppppppppuVar44[0xb])) {
              uVar38 = *(uint *)((longlong)pppppppppppuVar46 + ((ulonglong)local_1ba - 4));
              param_4 = (uint *******)(ulonglong)*(uint *)((longlong)local_78 + 4);
              in_stack_fffffffffffffce8 = (char *)local_5c;
              pcVar45 = (char *)CONCAT71((int7)((ulonglong)pcVar45 >> 8),3);
              FUN_14002f2c0((longlong *)local_78[9],
                            uVar38 >> 0x18 | (uVar38 & 0xff0000) >> 8 | (uVar38 & 0xff00) << 8 |
                            uVar38 << 0x18,'\x03',*(uint *)((longlong)local_78 + 4),
                            (uint *)in_stack_fffffffffffffce8);
              ppppppppppppuVar40 = local_78;
            }
            else {
              in_stack_fffffffffffffce8 =
                   "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a";
              pcVar45 = "database corruption";
              param_4 = (uint *******)0x105a9;
              FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",
                            2.65300971172837e-314,0x105a9);
              local_5c[0]._0_4_ = 0xb;
              ppppppppppppuVar40 = local_78;
            }
          }
        }
        uVar42 = (ulonglong)(uint)local_5c[0];
        if ((uint)local_5c[0] != 0) goto LAB_140049830;
        iVar19 = (int)local_258;
        uVar38 = (uint)local_98;
      }
LAB_14004a178:
      uVar36 = uVar36 + 1;
    } while ((longlong)uVar36 < (longlong)iVar19);
  }
  ppppppppppppuVar44 = local_248;
  param_4 = (uint *******)&local_1b8;
  pcVar45 = (char *)local_148;
  local_78 = (uint ************)CONCAT44(local_78._4_4_,iVar19);
  if (1 < (int)uVar20) {
    local_70 = pppppppppppuStack_240;
    local_68 = (uint ***********)(ulonglong)(uVar20 - 1);
    iVar19 = 0;
    pppppppppppuVar46 = (uint ***********)0x0;
    do {
      lVar41 = (&uStack_188)[(longlong)pppppppppppuVar46 + -6];
      lVar26 = (longlong)*(int *)((longlong)local_5c + ((longlong)pppppppppppuVar46 + -0x17) * 4);
      pcVar45 = (char *)ppppppppppppuVar44[lVar26];
      uVar17 = *(ushort *)((longlong)local_70 + lVar26 * 2);
      uVar38 = (uint)uVar17 + (int)local_1e8;
      in_stack_fffffffffffffce8 = (char *)((longlong)iVar19 + (longlong)local_168);
      if (*(char *)(lVar41 + 8) == '\0') {
        *(undefined4 *)(*(longlong *)(lVar41 + 0x50) + 8) = *(undefined4 *)pcVar45;
      }
      else if ((int)local_88 == 0) {
        pcVar45 = (char *)((longlong)pcVar45 + -4);
        if (uVar17 == 4) {
          uVar17 = (**(code **)(local_c0 + 0x78))(local_c0,pcVar45);
          uVar38 = (uint)uVar17;
        }
      }
      else {
        (**(code **)(lVar41 + 0x80))(lVar41,ppppppppppppuVar44[lVar26 + -1],&local_1d0);
        uVar42 = FUN_1400402d0((byte *)((longlong)in_stack_fffffffffffffce8 + 4),
                               CONCAT44(local_1d0._4_4_,(uint)local_1d0));
        uVar38 = (int)uVar42 + 4;
        pcVar45 = in_stack_fffffffffffffce8;
        in_stack_fffffffffffffce8 = (char *)(uint ***********)0x0;
      }
      lVar26 = 0;
      do {
        lVar14 = lVar26 + 0x30;
        lVar26 = lVar26 + 4;
      } while ((longlong)*(int *)((longlong)local_238 + lVar14) <= (longlong)pppppppppppuVar46);
      pppppppppppuVar32 = *(uint ************)((longlong)local_238 + lVar26 * 2 + -8);
      if ((pcVar45 <= pppppppppppuVar32) &&
         (pppppppppppuVar32 < (uint ***********)((longlong)(int)uVar38 + (longlong)pcVar45))) {
        in_stack_fffffffffffffce8 =
             "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a";
        uVar42 = 0xb;
        pcVar45 = "database corruption";
        param_4 = (uint *******)0x12095;
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      0x12095);
        goto LAB_140049830;
      }
      param_4 = (uint *******)(ulonglong)uVar38;
      FUN_140048250((longlong)local_c0,(int)local_d8 + (int)pppppppppppuVar46,(uint *)pcVar45,
                    (longlong *)param_4,(uint *)in_stack_fffffffffffffce8,*(uint *)(lVar41 + 4),
                    (uint *)local_5c);
      uVar42 = (ulonglong)(uint)local_5c[0];
      if ((uint)local_5c[0] != 0) goto LAB_140049830;
      iVar19 = iVar19 + uVar38;
      pppppppppppuVar46 = (uint ***********)((longlong)pppppppppppuVar46 + 1);
    } while (pppppppppppuVar46 != local_68);
  }
  uVar35 = 1 - uVar20;
  iVar19 = (int)local_a0;
  if ((int)uVar35 < (int)uVar20) {
    bVar49 = (int)local_88 == 0;
    local_70 = (uint ***********)CONCAT44(local_70._4_4_,(uint)local_b8);
    iVar34 = uVar20 * 2 + -1;
    ppppppppppppuVar44 = local_a0;
    do {
      uVar38 = -uVar35;
      if ((int)-uVar35 < 0) {
        uVar38 = uVar35;
      }
      uVar42 = (ulonglong)uVar38;
      if (*(char *)((longlong)&local_158 + uVar42) == '\0') {
        if ((int)uVar35 < 0) {
          if (*(int *)((longlong)local_5c + ((longlong)(int)uVar38 + -0x18) * 4) <=
              *(int *)((longlong)local_278 + (longlong)(int)uVar38 * 4 + -4)) goto LAB_14004a57d;
        }
        else {
          if (uVar35 == 0) {
            pcVar45 = (char *)0x0;
            iVar19 = 0;
            uVar38 = (uint)local_70;
          }
          else {
LAB_14004a57d:
            iVar19 = (int)local_78;
            if (uVar38 <= (uint)local_1d8) {
              iVar19 = *(int *)((longlong)local_278 + uVar42 * 4 + -4) + (uint)bVar49;
            }
            uVar38 = *(int *)((longlong)local_5c + (uVar42 - 0x18) * 4) + (uint)bVar49;
            pcVar45 = (char *)(ulonglong)uVar38;
            uVar38 = *(int *)((longlong)local_5c + (uVar42 - 0x17) * 4) - uVar38;
          }
          param_4 = (uint *******)(ulonglong)uVar38;
          lVar41 = (&uStack_188)[uVar42 - 6];
          in_stack_fffffffffffffce8 = (char *)&local_258;
          uVar25 = FUN_14004bb10(lVar41,iVar19,(uint)pcVar45,param_4,
                                 (longlong)in_stack_fffffffffffffce8);
          uVar38 = (uint)uVar25;
          if (uVar38 != 0) goto LAB_14004a688;
          *(undefined1 *)((longlong)&local_158 + uVar42) = 1;
          *(int *)(lVar41 + 0x14) = (int)local_120 - *(int *)((longlong)&local_f8 + uVar42 * 4);
          ppppppppppppuVar44 = local_a0;
        }
      }
      iVar19 = (int)ppppppppppppuVar44;
      uVar35 = uVar35 + 1;
      iVar34 = iVar34 + -1;
    } while (iVar34 != 0);
  }
  plVar16 = local_90;
  pcVar43 = local_c0;
  local_5c[0]._0_4_ = 0;
  if (((local_79 == '\x01') && (*(short *)(local_c0 + 0x18) == 0)) &&
     (puVar27 = (undefined1 *)CONCAT44(local_1b8._4_4_,(uint)local_1b8),
     (int)(uint)(byte)local_c0[9] <= *(int *)(puVar27 + 0x14))) {
    uVar25 = FUN_14004b1f0((longlong)puVar27,-1);
    local_5c[0]._0_4_ = (uint)uVar25;
    pcVar45 = (char *)local_5c;
    FUN_14004b6d0((longlong)puVar27,pcVar43,(int *)pcVar45);
    iVar19 = (int)local_a0;
    uVar42 = (ulonglong)(uint)local_5c[0];
    iVar34 = (int)local_1d8;
    if ((uint)local_5c[0] == 0) {
      pcVar45 = (char *)(ulonglong)*(uint *)(puVar27 + 4);
      uVar38 = FUN_140046cc0(*(longlong **)(puVar27 + 0x48),puVar27,(ulonglong)pcVar45);
      iVar19 = (int)local_a0;
      uVar42 = (ulonglong)uVar38;
    }
  }
  else {
    uVar42 = 0;
    iVar34 = (int)local_1d8;
    if (((0 < iVar19) && (*(char *)((longlong)local_90 + 0x21) != '\0')) && (local_5d == 0)) {
      ppppppppppppuVar44 = (uint ************)0x0;
      do {
        uVar38 = *(uint *)(*(longlong *)((&uStack_188)[(longlong)ppppppppppppuVar44 - 6] + 0x50) + 8
                          );
        uVar35 = *(uint *)((&uStack_188)[(longlong)ppppppppppppuVar44 - 6] + 4);
        param_4 = (uint *******)(ulonglong)uVar35;
        pcVar45 = (char *)CONCAT71((int7)((ulonglong)pcVar45 >> 8),5);
        in_stack_fffffffffffffce8 = (char *)local_5c;
        FUN_14002f2c0(plVar16,uVar38 >> 0x18 | (uVar38 & 0xff0000) >> 8 | (uVar38 & 0xff00) << 8 |
                              uVar38 << 0x18,'\x05',uVar35,(uint *)local_5c);
        ppppppppppppuVar44 = (uint ************)((longlong)ppppppppppppuVar44 + 1);
      } while (ppppppppppppuVar48 != ppppppppppppuVar44);
      uVar42 = (ulonglong)(uint)local_5c[0];
      iVar19 = (int)local_a0;
    }
  }
  if ((int)uVar20 <= iVar34) {
    if (iVar34 < iVar19) {
      iVar34 = iVar19;
    }
    do {
      if ((int)uVar42 == 0) {
        pppppppppppuVar46 = local_148[(longlong)ppppppppppppuVar48];
        pcVar45 = (char *)(ulonglong)*(uint *)((longlong)pppppppppppuVar46 + 4);
        uVar38 = FUN_140046cc0((longlong *)pppppppppppuVar46[9],(undefined1 *)pppppppppppuVar46,
                               (ulonglong)pcVar45);
        uVar42 = (ulonglong)uVar38;
      }
      ppppppppppppuVar48 = (uint ************)((longlong)ppppppppppppuVar48 + 1);
    } while ((uint ************)(ulonglong)(iVar34 + 1) != ppppppppppppuVar48);
  }
LAB_140049830:
  ppppppppppppuVar48 = local_248;
  param_3 = pcVar45;
  if (local_248 != (uint ************)0x0) {
    if (DAT_14011ca28 != 0) {
      iVar19 = (*DAT_14011ca60)(local_248);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar19;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
      param_3 = pcVar45;
    }
    (*DAT_14011ca50)(ppppppppppppuVar48);
  }
LAB_140049865:
  uVar24 = (ulonglong)local_c4;
  uVar36 = 0;
  do {
    if (local_148[uVar36] != (uint ***********)0x0) {
      ppppppppppuVar5 = local_148[uVar36][0xe];
      if ((*(byte *)((longlong)ppppppppppuVar5 + 0x34) & 0x20) == 0) {
        FUN_1400208a0(ppppppppppuVar5);
      }
      else {
        pppppppppuVar6 = ppppppppppuVar5[5];
        *(int *)(pppppppppuVar6 + 0x13) = *(int *)(pppppppppuVar6 + 0x13) + -1;
        ppppppppppuVar5[4] = (uint *********)pppppppppuVar6[0x15];
        pppppppppuVar6[0x15] = (uint ********)ppppppppppuVar5;
        param_3 = (char *)ppppppppppuVar5[1];
        param_4 = *pppppppppuVar6[9];
        (*(code *)param_4[0x12])
                  (pppppppppuVar6[9],
                   (ulonglong)(*(int *)(ppppppppppuVar5 + 6) - 1) * (longlong)pppppppppuVar6[0x18],
                   param_3,param_4,in_stack_fffffffffffffce8);
      }
    }
    param_1 = local_110;
    uVar36 = uVar36 + 1;
  } while (uVar24 != uVar36);
  puVar47 = local_118;
  pppppppppppuVar46 = local_108;
  if (0 < (int)uVar20) {
    uVar24 = 0;
    do {
      if ((&uStack_188)[uVar24 - 6] != 0) {
        puVar47 = *(undefined8 **)((&uStack_188)[uVar24 - 6] + 0x70);
        if ((*(byte *)((longlong)puVar47 + 0x34) & 0x20) == 0) {
          FUN_1400208a0(puVar47);
        }
        else {
          lVar41 = puVar47[5];
          *(int *)(lVar41 + 0x98) = *(int *)(lVar41 + 0x98) + -1;
          puVar47[4] = *(undefined8 *)(lVar41 + 0xa8);
          *(undefined8 **)(lVar41 + 0xa8) = puVar47;
          param_3 = (char *)puVar47[1];
          param_4 = (uint *******)**(undefined8 **)(lVar41 + 0x48);
          (*(code *)param_4[0x12])
                    (*(undefined8 **)(lVar41 + 0x48),
                     (ulonglong)(*(int *)(puVar47 + 6) - 1) * *(longlong *)(lVar41 + 0xc0));
        }
      }
      uVar24 = uVar24 + 1;
      puVar47 = local_118;
      pppppppppppuVar46 = local_108;
    } while (uVar20 != uVar24);
  }
joined_r0x000140049979:
  if (puVar47 != (undefined8 *)0x0) {
    if ((puVar47 < DAT_14011eb00) || (DAT_14011eb08 <= puVar47)) {
      iVar19 = (*DAT_14011ca60)(puVar47);
      _DAT_14011e7b0 = _DAT_14011e7b0 - iVar19;
      if (DAT_14011ca28 != 0) {
        iVar19 = (*DAT_14011ca60)(puVar47);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar19;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar47);
    }
    else {
      DAT_14011e7a8 = DAT_14011e7a8 + -1;
      *puVar47 = DAT_14011eb18;
      DAT_14011eb20 = DAT_14011eb20 + 1;
      DAT_14011eb24 = (uint)(DAT_14011eb20 < DAT_14011eafc);
      DAT_14011eb18 = puVar47;
    }
  }
  puVar47 = local_168;
LAB_140049a20:
  *(undefined1 *)((longlong)pppppppppppuVar46 + 0xc) = 0;
  ppppppppppuVar5 = pppppppppppuVar46[0xe];
  if ((*(byte *)((longlong)ppppppppppuVar5 + 0x34) & 0x20) == 0) {
    FUN_1400208a0(ppppppppppuVar5);
  }
  else {
    pppppppppuVar6 = ppppppppppuVar5[5];
    *(int *)(pppppppppuVar6 + 0x13) = *(int *)(pppppppppuVar6 + 0x13) + -1;
    ppppppppppuVar5[4] = (uint *********)pppppppppuVar6[0x15];
    pppppppppuVar6[0x15] = (uint ********)ppppppppppuVar5;
    param_3 = (char *)ppppppppppuVar5[1];
    param_4 = *pppppppppuVar6[9];
    (*(code *)param_4[0x12])
              (pppppppppuVar6[9],
               (ulonglong)(*(int *)(ppppppppppuVar5 + 6) - 1) * (longlong)pppppppppuVar6[0x18]);
  }
  cVar33 = param_1[0x54];
  param_1[0x54] = cVar33 + -1;
  pppppppppppuVar32 = *(uint ************)(param_1 + (longlong)(char)(cVar33 + -1) * 8 + 0x90);
LAB_14004860a:
  *(uint ************)(param_1 + 0x88) = pppppppppppuVar32;
  pppppppppppuVar46 = pppppppppppuVar32;
  if ((int)uVar42 != 0) {
LAB_14004aa52:
    if (puVar47 != (undefined8 *)0x0) {
      if ((puVar47 < DAT_14011eb00) || (DAT_14011eb08 <= puVar47)) {
        iVar19 = (*DAT_14011ca60)(puVar47);
        _DAT_14011e7b0 = _DAT_14011e7b0 - iVar19;
        if (DAT_14011ca28 != 0) {
          iVar19 = (*DAT_14011ca60)(puVar47);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar19;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar47);
      }
      else {
        DAT_14011e7a8 = DAT_14011e7a8 + -1;
        *puVar47 = DAT_14011eb18;
        DAT_14011eb20 = DAT_14011eb20 + 1;
        DAT_14011eb24 = (uint)(DAT_14011eb20 < DAT_14011eafc);
        DAT_14011eb18 = puVar47;
      }
    }
    return uVar42;
  }
  goto LAB_14004861a;
LAB_14004a688:
  uVar20 = (uint)ppppppppppppuVar48;
  uVar42 = (ulonglong)uVar38;
  goto LAB_140049830;
}


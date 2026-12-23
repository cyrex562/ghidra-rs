
/* WARNING: Type propagation algorithm not settling */

ulonglong FUN_14009de40(undefined **param_1,undefined **param_2,undefined *param_3,uint param_4,
                       int *param_5,ulonglong param_6)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  undefined *puVar4;
  bool bVar5;
  undefined8 uVar6;
  code *pcVar7;
  code *pcVar8;
  code *pcVar9;
  code *pcVar10;
  code ***pppcVar11;
  byte bVar12;
  byte bVar13;
  byte bVar14;
  code cVar15;
  char cVar16;
  ushort uVar17;
  uint uVar18;
  undefined4 uVar19;
  undefined4 uVar20;
  int iVar21;
  code *pcVar22;
  code **ppcVar23;
  longlong *plVar24;
  longlong lVar25;
  byte *pbVar26;
  uint *puVar27;
  undefined7 extraout_var;
  char *pcVar28;
  char *pcVar29;
  code **ppcVar30;
  undefined7 extraout_var_00;
  undefined1 uVar31;
  uint uVar32;
  ulonglong uVar33;
  code *pcVar34;
  code *pcVar35;
  code cVar36;
  uint uVar37;
  longlong lVar38;
  code **ppcVar39;
  code **ppcVar40;
  code **ppcVar41;
  undefined1 *puVar42;
  uint uVar43;
  undefined8 *puVar44;
  undefined *puVar45;
  longlong lVar46;
  longlong *plVar47;
  byte *pbVar48;
  int *piVar49;
  code *pcVar50;
  int iVar51;
  ulonglong uVar52;
  char *pcVar53;
  longlong lVar54;
  int iVar55;
  uint uVar56;
  int iVar57;
  code **ppcVar58;
  ulonglong uVar59;
  uint uVar60;
  undefined8 *puVar61;
  longlong *plVar62;
  bool bVar63;
  code **local_1a8;
  int local_1a0;
  code *local_198;
  code *pcStack_190;
  undefined8 local_188;
  undefined8 uStack_180;
  undefined1 local_178;
  undefined2 uStack_177;
  undefined1 uStack_175;
  short sStack_174;
  undefined2 uStack_172;
  undefined8 uStack_170;
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158;
  undefined2 local_140;
  code *local_128;
  code **local_120;
  int local_114;
  code *local_110;
  longlong *local_108;
  code **local_100;
  code *local_f8;
  code **local_f0;
  code **local_e8;
  uint local_dc;
  code **local_d8;
  ulonglong local_d0;
  uint local_c8;
  uint local_c4;
  code **local_c0;
  ulonglong local_b8;
  ulonglong local_b0;
  undefined *local_a8;
  code **local_a0;
  undefined8 local_98;
  uint local_8c;
  code **local_88;
  uint local_7c;
  code **local_78;
  code *local_70;
  undefined8 *local_68;
  code **local_60;
  
  bVar13 = *(byte *)(param_5 + 0xd);
  lVar38 = (ulonglong)bVar13 * 0x70;
  uVar56 = *(uint *)(*(longlong *)(param_3 + 8) + 0x4c + lVar38);
  pcVar35 = (code *)(ulonglong)uVar56;
  uVar59 = param_6;
  if (0 < (longlong)*(int *)(param_3 + 0x25c)) {
    uVar52 = 0;
    do {
      if (*(uint *)(param_3 + uVar52 * 4 + 0x260) == uVar56) {
        uVar59 = param_6 & ~(1L << (uVar52 & 0x3f));
        break;
      }
      uVar52 = uVar52 + 1;
    } while ((longlong)*(int *)(param_3 + 0x25c) != uVar52);
  }
  puVar45 = *param_1;
  local_88 = *(code ***)(param_5 + 0x14);
  lVar38 = *(longlong *)(param_3 + 8) + lVar38;
  local_68 = (undefined8 *)(lVar38 + 8);
  *(ulonglong *)(param_5 + 0x16) = uVar59;
  uVar59 = *(ulonglong *)(param_3 + 0x68) >> ((byte)param_4 & 0x3f);
  iVar55 = *(int *)((longlong)param_1 + 0x44);
  uVar18 = iVar55 - 1;
  param_5[4] = uVar18;
  param_5[3] = uVar18;
  uVar32 = iVar55 - 2;
  local_110 = (code *)(ulonglong)uVar32;
  *(uint *)((longlong)param_1 + 0x44) = uVar32;
  param_5[6] = uVar32;
  local_70 = (code *)param_3;
  local_60 = (code **)param_2;
  if ((bVar13 != 0) && ((*(byte *)(lVar38 + 0x44) & 8) != 0)) {
    iVar51 = *(int *)(param_1 + 7) + 1;
    *(int *)(param_1 + 7) = iVar51;
    *param_5 = iVar51;
    iVar55 = *(int *)(param_2 + 0x13);
    lVar38 = (longlong)iVar55;
    if (iVar55 < *(int *)((longlong)param_2 + 0x9c)) {
      *(int *)(param_2 + 0x13) = iVar55 + 1;
      puVar4 = param_2[0x12];
      *(undefined8 *)(puVar4 + lVar38 * 0x18) = 0x46;
      *(int *)(puVar4 + lVar38 * 0x18 + 8) = iVar51;
      *(undefined4 *)(puVar4 + lVar38 * 0x18 + 0xc) = 0;
      *(undefined8 *)(puVar4 + lVar38 * 0x18 + 0x10) = 0;
    }
    else {
      FUN_1400535b0((longlong)param_2,0x46,0,iVar51,0);
    }
  }
  ppcVar39 = local_60;
  pcVar34 = local_70;
  uVar52 = (ulonglong)param_4;
  if (0 < (int)param_4) {
    pcVar22 = local_70 + (ulonglong)param_4 * 0x60 + 0x360;
    uVar52 = (ulonglong)param_4;
    do {
      if (*(int *)pcVar22 != 0) goto LAB_14009dfe0;
      pcVar22 = pcVar22 + -0x60;
      uVar33 = uVar52 - 1;
      bVar63 = 0 < (longlong)uVar52;
      uVar52 = uVar33;
    } while (uVar33 != 0 && bVar63);
    uVar52 = 0;
  }
LAB_14009dfe0:
  local_128 = local_70 + 0x70;
  uVar32 = *(uint *)(local_68 + 8);
  ppcVar41 = (code **)(ulonglong)uVar32;
  local_c8 = uVar56;
  local_78 = (code **)param_1;
  if ((uVar32 & 0x10) != 0) {
    uVar19 = *(undefined4 *)(local_68 + 6);
    uVar56 = *(uint *)((longlong)local_68 + 0x34);
    uVar32 = *(uint *)(local_60 + 0x13);
    lVar38 = (longlong)(int)uVar32;
    if ((int)uVar32 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
      *(uint *)(local_60 + 0x13) = uVar32 + 1;
      pcVar35 = local_60[0x12];
      *(undefined4 *)(pcVar35 + lVar38 * 0x18) = 0xd;
      *(uint *)(pcVar35 + lVar38 * 0x18 + 4) = uVar56;
      *(undefined4 *)(pcVar35 + lVar38 * 0x18 + 8) = 0;
      *(undefined4 *)(pcVar35 + lVar38 * 0x18 + 0xc) = uVar19;
      *(undefined8 *)(pcVar35 + lVar38 * 0x18 + 0x10) = 0;
    }
    else {
      FUN_1400535b0((longlong)local_60,0xd,uVar56,0,uVar19);
    }
    uVar32 = *(uint *)(local_60 + 0x13);
    if ((int)uVar32 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
      pcVar35 = (code *)(longlong)(int)uVar32;
      *(uint *)(local_60 + 0x13) = uVar32 + 1;
      ppcVar41 = (code **)local_60[0x12];
      *(uint *)(ppcVar41 + (longlong)pcVar35 * 3) = 0xe;
      *(uint *)((longlong)ppcVar41 + (longlong)pcVar35 * 0x18 + 4) = uVar56;
      *(uint *)(ppcVar41 + (longlong)pcVar35 * 3 + 1) = uVar18;
      pbVar48 = (byte *)((longlong)ppcVar41 + (longlong)pcVar35 * 0x18 + 0xc);
      pbVar48[0] = 0;
      pbVar48[1] = 0;
      pbVar48[2] = 0;
      pbVar48[3] = 0;
      ppcVar41[(longlong)pcVar35 * 3 + 2] = (code *)0x0;
    }
    else {
      ppcVar41 = (code **)0xe;
      pcVar35 = (code *)(ulonglong)uVar56;
      uVar32 = FUN_1400535b0((longlong)local_60,0xe,uVar56,uVar18,0);
    }
    param_5[0xf] = uVar32;
    *(undefined1 *)((longlong)param_5 + 0x35) = 0xb;
    ppcVar39 = (code **)0x0;
    puVar44 = local_68;
    pcVar34 = local_70;
    goto LAB_14009e7ed;
  }
  uVar37 = (uint)uVar59;
  uVar60 = uVar37 & 1;
  ppcVar58 = (code **)(ulonglong)uVar60;
  uVar43 = *(uint *)(local_88 + 5);
  if ((uVar43 & 0x400) == 0) {
    uVar3 = *(uint *)(local_70 + (longlong)(int)uVar52 * 0x60 + 0x36c);
    uVar52 = (ulonglong)uVar3;
    if (((uVar43 & 0x100) != 0) && ((uVar43 & 5) != 0)) {
      plVar47 = *(longlong **)local_88[7];
      iVar55 = *(int *)(param_1 + 7);
      uVar18 = iVar55 + 1;
      *(uint *)(param_1 + 7) = uVar18;
      uVar18 = FUN_1400a9460((ulonglong *)param_1,plVar47,param_5,0,uVar37 & 1,uVar18);
      pcVar34 = local_70;
      uVar32 = iVar55 + 1;
      if ((uVar32 != 0) && (uVar18 != uVar32)) {
        bVar13 = *(byte *)((longlong)param_1 + 0x1f);
        if ((ulonglong)bVar13 < 8) {
          *(byte *)((longlong)param_1 + 0x1f) = bVar13 + 1;
          *(uint *)((longlong)param_1 + (ulonglong)bVar13 * 4 + 200) = uVar32;
        }
      }
      uVar32 = param_5[4];
      uVar43 = *(uint *)(local_60 + 0x13);
      pcVar22 = (code *)(longlong)(int)uVar43;
      if ((int)uVar43 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
        *(uint *)(local_60 + 0x13) = uVar43 + 1;
        ppcVar39 = (code **)local_60[0x12];
        *(uint *)(ppcVar39 + (longlong)pcVar22 * 3) = 0x20;
        *(uint *)((longlong)ppcVar39 + (longlong)pcVar22 * 0x18 + 4) = uVar56;
        *(uint *)(ppcVar39 + (longlong)pcVar22 * 3 + 1) = uVar32;
        *(uint *)((longlong)ppcVar39 + (longlong)pcVar22 * 0x18 + 0xc) = uVar18;
        ppcVar39[(longlong)pcVar22 * 3 + 2] = (code *)0x0;
      }
      else {
        ppcVar39 = (code **)0x20;
        FUN_1400535b0((longlong)local_60,0x20,uVar56,uVar32,uVar18);
        pcVar22 = pcVar35;
      }
      *(undefined1 *)((longlong)param_5 + 0x35) = 0xb3;
LAB_14009e7e4:
      ppcVar41 = ppcVar39;
      pcVar35 = pcVar22;
LAB_14009e7e6:
      ppcVar39 = (code **)0x0;
      puVar44 = local_68;
      goto LAB_14009e7ed;
    }
    if ((~uVar43 & 0x102) != 0) {
      if ((uVar43 & 0x200) == 0) {
        if ((uVar43 & 0x2000) == 0) {
          if ((uVar32 & 0x20) == 0) {
            *(undefined *)((longlong)param_5 + 0x35) = (&DAT_140105d4c)[uVar37 & 1];
            param_5[0xe] = uVar56;
            ppcVar41 = (code **)(ulonglong)(byte)(&DAT_140105d4e)[uVar37 & 1];
            iVar55 = FUN_1400534d0((longlong)local_60,(&DAT_140105d4e)[uVar37 & 1],uVar56,uVar3);
            param_5[0xf] = iVar55 + 1;
            *(undefined1 *)((longlong)param_5 + 0x37) = 1;
          }
          else {
            *(undefined1 *)((longlong)param_5 + 0x35) = 0xb3;
            pcVar35 = local_70;
          }
          pcVar34 = local_70;
        }
        else {
          local_d0 = (ulonglong)*(uint *)((longlong)param_1 + 0x34);
          *(uint *)((longlong)param_1 + 0x34) = *(uint *)((longlong)param_1 + 0x34) + 1;
          iVar55 = *(int *)(param_1 + 7) + 1;
          *(int *)(param_1 + 7) = iVar55;
          uVar56 = *(int *)((longlong)param_1 + 0x44) - 1;
          *(uint *)((longlong)param_1 + 0x44) = uVar56;
          uVar59 = local_68[4];
          ppcVar39 = *(code ***)local_88[7];
          local_88 = (code **)ppcVar39[4];
          *(undefined1 *)((longlong)param_5 + 0x35) = 0x42;
          local_e8 = (code **)CONCAT44(local_e8._4_4_,iVar55);
          param_5[0xe] = iVar55;
          local_b8 = uVar59;
          if ((byte)local_70[0x40] < 2) {
            ppcVar41 = *(code ***)(local_70 + 8);
            local_a8 = puVar45;
          }
          else {
            uVar18 = (byte)local_70[0x40] - param_4;
            local_a8 = puVar45;
            ppcVar41 = (code **)FUN_140013c20((longlong)puVar45,
                                              (longlong)(int)(uVar18 - 1) * 0x70 + 0x78);
            if (ppcVar41 == (code **)0x0) {
              return param_6;
            }
            *(uint *)((longlong)ppcVar41 + 4) = uVar18 & 0xff;
            *(uint *)ppcVar41 = uVar18 & 0xff;
            pcVar35 = (code *)local_68[0xd];
            ppcVar41[0xd] = (code *)local_68[0xc];
            ppcVar41[0xe] = pcVar35;
            pcVar35 = (code *)local_68[0xb];
            ppcVar41[0xb] = (code *)local_68[10];
            ppcVar41[0xc] = pcVar35;
            pcVar35 = (code *)local_68[9];
            ppcVar41[9] = (code *)local_68[8];
            ppcVar41[10] = pcVar35;
            pcVar35 = (code *)*local_68;
            pcVar22 = (code *)local_68[1];
            pcVar50 = (code *)local_68[2];
            pcVar7 = (code *)local_68[3];
            pcVar8 = (code *)local_68[4];
            pcVar9 = (code *)local_68[5];
            pcVar10 = (code *)local_68[7];
            ppcVar41[7] = (code *)local_68[6];
            ppcVar41[8] = pcVar10;
            ppcVar41[5] = pcVar8;
            ppcVar41[6] = pcVar9;
            ppcVar41[3] = pcVar50;
            ppcVar41[4] = pcVar7;
            ppcVar41[1] = pcVar35;
            ppcVar41[2] = pcVar22;
            if (1 < (int)uVar18) {
              lVar38 = *(longlong *)(pcVar34 + 8);
              lVar25 = lVar38 + 8;
              lVar46 = 1;
              if (uVar18 == 2) {
LAB_14009f021:
                lVar54 = (ulonglong)*(byte *)(param_5 + lVar46 * 0x18 + 0xd) * 0x70;
                puVar44 = (undefined8 *)(lVar38 + 0x68 + lVar54);
                pcVar35 = (code *)puVar44[1];
                ppcVar41[lVar46 * 0xe + 0xd] = (code *)*puVar44;
                (ppcVar41 + lVar46 * 0xe + 0xd)[1] = pcVar35;
                puVar44 = (undefined8 *)(lVar38 + 0x58 + lVar54);
                pcVar35 = (code *)puVar44[1];
                ppcVar41[lVar46 * 0xe + 0xb] = (code *)*puVar44;
                (ppcVar41 + lVar46 * 0xe + 0xb)[1] = pcVar35;
                puVar44 = (undefined8 *)(lVar38 + 0x48 + lVar54);
                pcVar35 = (code *)puVar44[1];
                ppcVar41[lVar46 * 0xe + 9] = (code *)*puVar44;
                (ppcVar41 + lVar46 * 0xe + 9)[1] = pcVar35;
                pcVar35 = *(code **)(lVar25 + lVar54);
                pcVar22 = (code *)((undefined8 *)(lVar25 + lVar54))[1];
                puVar44 = (undefined8 *)(lVar38 + 0x18 + lVar54);
                pcVar50 = (code *)*puVar44;
                pcVar7 = (code *)puVar44[1];
                puVar44 = (undefined8 *)(lVar38 + 0x28 + lVar54);
                pcVar8 = (code *)*puVar44;
                pcVar9 = (code *)puVar44[1];
                puVar44 = (undefined8 *)(lVar38 + 0x38 + lVar54);
                pcVar10 = (code *)puVar44[1];
                ppcVar41[lVar46 * 0xe + 7] = (code *)*puVar44;
                (ppcVar41 + lVar46 * 0xe + 7)[1] = pcVar10;
                ppcVar41[lVar46 * 0xe + 5] = pcVar8;
                (ppcVar41 + lVar46 * 0xe + 5)[1] = pcVar9;
                ppcVar41[lVar46 * 0xe + 3] = pcVar50;
                (ppcVar41 + lVar46 * 0xe + 3)[1] = pcVar7;
                ppcVar41[lVar46 * 0xe + 1] = pcVar35;
                (ppcVar41 + lVar46 * 0xe + 1)[1] = pcVar22;
              }
              else {
                pbVar48 = (byte *)(param_5 + 0x3d);
                ppcVar58 = ppcVar41 + 0xf;
                do {
                  lVar54 = (ulonglong)pbVar48[-0x60] * 0x70;
                  puVar44 = (undefined8 *)(lVar38 + 0x68 + lVar54);
                  pcVar35 = (code *)puVar44[1];
                  ppcVar58[0xc] = (code *)*puVar44;
                  ppcVar58[0xd] = pcVar35;
                  puVar44 = (undefined8 *)(lVar38 + 0x58 + lVar54);
                  pcVar35 = (code *)puVar44[1];
                  ppcVar58[10] = (code *)*puVar44;
                  ppcVar58[0xb] = pcVar35;
                  puVar44 = (undefined8 *)(lVar38 + 0x48 + lVar54);
                  pcVar35 = (code *)puVar44[1];
                  ppcVar58[8] = (code *)*puVar44;
                  ppcVar58[9] = pcVar35;
                  pcVar35 = *(code **)(lVar25 + lVar54);
                  pcVar22 = (code *)((undefined8 *)(lVar25 + lVar54))[1];
                  puVar44 = (undefined8 *)(lVar38 + 0x18 + lVar54);
                  pcVar50 = (code *)*puVar44;
                  pcVar7 = (code *)puVar44[1];
                  puVar44 = (undefined8 *)(lVar38 + 0x28 + lVar54);
                  pcVar8 = (code *)*puVar44;
                  pcVar9 = (code *)puVar44[1];
                  puVar44 = (undefined8 *)(lVar38 + 0x38 + lVar54);
                  pcVar10 = (code *)puVar44[1];
                  ppcVar58[6] = (code *)*puVar44;
                  ppcVar58[7] = pcVar10;
                  ppcVar58[4] = pcVar8;
                  ppcVar58[5] = pcVar9;
                  ppcVar58[2] = pcVar50;
                  ppcVar58[3] = pcVar7;
                  *ppcVar58 = pcVar35;
                  ppcVar58[1] = pcVar22;
                  lVar54 = (ulonglong)*pbVar48 * 0x70;
                  puVar44 = (undefined8 *)(lVar38 + 0x58 + lVar54);
                  pcVar35 = (code *)puVar44[1];
                  ppcVar58[0x18] = (code *)*puVar44;
                  ppcVar58[0x19] = pcVar35;
                  puVar44 = (undefined8 *)(lVar38 + 0x48 + lVar54);
                  pcVar35 = (code *)puVar44[1];
                  ppcVar58[0x16] = (code *)*puVar44;
                  ppcVar58[0x17] = pcVar35;
                  pcVar35 = *(code **)(lVar25 + lVar54);
                  pcVar22 = (code *)((undefined8 *)(lVar25 + lVar54))[1];
                  puVar44 = (undefined8 *)(lVar38 + 0x18 + lVar54);
                  pcVar50 = (code *)*puVar44;
                  pcVar7 = (code *)puVar44[1];
                  puVar44 = (undefined8 *)(lVar38 + 0x28 + lVar54);
                  pcVar8 = (code *)*puVar44;
                  pcVar9 = (code *)puVar44[1];
                  puVar44 = (undefined8 *)(lVar38 + 0x38 + lVar54);
                  pcVar10 = (code *)puVar44[1];
                  ppcVar58[0x14] = (code *)*puVar44;
                  ppcVar58[0x15] = pcVar10;
                  ppcVar58[0x12] = pcVar8;
                  ppcVar58[0x13] = pcVar9;
                  ppcVar58[0x10] = pcVar50;
                  ppcVar58[0x11] = pcVar7;
                  ppcVar58[0xe] = pcVar35;
                  ppcVar58[0xf] = pcVar22;
                  puVar44 = (undefined8 *)(lVar38 + 0x68 + lVar54);
                  pcVar35 = (code *)puVar44[1];
                  ppcVar58[0x1a] = (code *)*puVar44;
                  ppcVar58[0x1b] = pcVar35;
                  pbVar48 = pbVar48 + 0xc0;
                  ppcVar58 = ppcVar58 + 0x1c;
                  lVar54 = lVar46 - ((ulonglong)uVar18 - 1 & 0xfffffffffffffffe);
                  lVar46 = lVar46 + 2;
                } while (lVar54 != -1);
                if (((ulonglong)uVar18 - 1 & 1) != 0) goto LAB_14009f021;
              }
              uVar59 = local_b8;
            }
          }
          local_98 = (code **)0x0;
          local_b0 = local_b0 & 0xffffffff00000000;
          if (((byte)pcVar34[0x3c] & 0x10) == 0) {
            if ((*(byte *)(uVar59 + 0x30) & 0x80) == 0) {
              uVar18 = *(int *)(param_1 + 7) + 1;
              local_98 = (code **)(ulonglong)uVar18;
              *(uint *)(param_1 + 7) = uVar18;
              FUN_1400534d0((longlong)local_60,0x49,0,uVar18);
            }
            else {
              for (lVar38 = *(longlong *)(uVar59 + 0x10); lVar38 != 0;
                  lVar38 = *(longlong *)(lVar38 + 0x28)) {
                if ((*(uint *)(lVar38 + 100) & 3) == 2) goto LAB_1400a008b;
              }
              lVar38 = 0;
LAB_1400a008b:
              uVar18 = *(uint *)((longlong)param_1 + 0x34);
              local_98 = (code **)(ulonglong)uVar18;
              *(uint *)((longlong)param_1 + 0x34) = uVar18 + 1;
              FUN_1400534d0((longlong)local_60,0x73,uVar18,(uint)*(ushort *)(lVar38 + 0x5e));
              FUN_140074590((ulonglong *)param_1,lVar38);
              pcVar34 = local_70;
            }
            local_b0 = CONCAT44(local_b0._4_4_,*(int *)(param_1 + 7) + 1);
            *(int *)(param_1 + 7) = *(int *)(param_1 + 7) + 1;
          }
          pcVar53 = (char *)((ulonglong)local_e8 & 0xffffffff);
          local_114 = FUN_1400534d0((longlong)local_60,0x46,0,local_e8._0_4_);
          iVar55 = *(int *)(pcVar34 + 0x84);
          local_d8 = ppcVar41;
          if (iVar55 < 2) {
            local_f0 = (code **)0x0;
            ppcVar41 = local_88;
          }
          else {
            pcVar29 = (char *)0x0;
            lVar38 = 0;
            lVar25 = 0;
            do {
              lVar46 = *(longlong *)(pcVar34 + 0x90);
              if ((((code **)(lVar46 + lVar38) != ppcVar39) &&
                  ((*(byte *)(lVar46 + 0x12 + lVar38) & 6) == 0)) &&
                 ((*(ushort *)(lVar46 + 0x14 + lVar38) & 0x1fff) != 0)) {
                if (*(char **)(lVar46 + lVar38) == (char *)0x0) {
                  pcVar28 = (char *)0x0;
                }
                else {
                  pcVar53 = (char *)0x0;
                  pcVar28 = FUN_14007fd20((longlong)local_a8,*(char **)(lVar46 + lVar38),0,
                                          (undefined8 *)0x0);
                }
                pcVar29 = FUN_140068ef0((longlong *)param_1,pcVar29,pcVar28);
                iVar55 = *(int *)(pcVar34 + 0x84);
              }
              ppcVar41 = local_88;
              lVar25 = lVar25 + 1;
              lVar38 = lVar38 + 0x38;
            } while (lVar25 < iVar55);
            if (pcVar29 == (char *)0x0) {
              local_f0 = (code **)0x0;
            }
            else {
              local_f0 = (code **)FUN_14005c270((longlong *)param_1,0x2c,(char *)0x0,pcVar29);
              pcVar53 = pcVar29;
            }
          }
          ppcVar58 = local_78;
          ppcVar23 = local_d8;
          bVar63 = true;
          FUN_14007d180(local_78,'\x01',"MULTI-INDEX OR",pcVar53);
          if ((int)*(uint *)((longlong)ppcVar41 + 0x14) < 1) {
            FUN_140090d70((longlong)ppcVar58);
            param_5[0x10] = 0;
            param_5[0x11] = 0;
          }
          else {
            local_108 = (longlong *)(local_b8 + 0x10);
            uVar59 = 0;
            local_a0 = (code **)((ulonglong)local_a0 & 0xffffffff00000000);
            local_f8 = (code *)0x0;
            ppcVar40 = local_f0;
            local_120 = ppcVar39;
            local_c4 = uVar56;
            do {
              puVar45 = local_a8;
              pcVar35 = ppcVar41[4] + uVar59 * 0x38;
              if ((*(uint *)(ppcVar41[4] + uVar59 * 0x38 + 0x1c) == local_c8) ||
                 (((byte)pcVar35[0x15] & 4) != 0)) {
                pcVar53 = *(char **)pcVar35;
                if (pcVar53 == (char *)0x0) {
                  if (local_a8[99] == '\0') {
                    ppcVar39 = (code **)0x0;
                    goto LAB_1400a02cb;
                  }
                }
                else {
                  ppcVar39 = (code **)FUN_14007fd20((longlong)local_a8,pcVar53,0,(undefined8 *)0x0);
                  ppcVar41 = local_88;
                  if (puVar45[99] == '\0') {
LAB_1400a02cb:
                    ppcVar30 = ppcVar39;
                    if (ppcVar40 != (code **)0x0) {
                      ppcVar40[2] = (code *)ppcVar39;
                      ppcVar30 = ppcVar40;
                    }
                    uVar18 = (uint)uVar59;
                    local_c0 = ppcVar39;
                    FUN_14007d180(ppcVar58,'\x01',"INDEX %d",(ulonglong)(uVar18 + 1));
                    ppcVar30 = (code **)FUN_140091ff0(ppcVar58,(uint *)ppcVar23,(uint *)ppcVar30,
                                                      (int *)0x0,(int *)0x0,0x20,(int)local_d0);
                    pcVar34 = local_70;
                    ppcVar39 = local_c0;
                    if (ppcVar30 != (code **)0x0) {
                      iVar55 = 0;
                      local_100 = ppcVar30;
                      FUN_14009d990((longlong *)ppcVar58,(longlong)ppcVar23,
                                    (longlong)(ppcVar30 + 0x6c),0);
                      pcVar34 = local_70;
                      ppcVar39 = local_60;
                      if (((byte)local_70[0x3c] & 0x10) == 0) {
                        if (uVar59 == *(uint *)((longlong)ppcVar41 + 0x14) - 1) {
                          uVar18 = 0xffffffff;
                        }
                        plVar47 = local_108;
                        if ((*(byte *)(local_b8 + 0x30) & 0x80) == 0) {
                          iVar55 = (int)local_b0;
                          FUN_14007ac70((longlong *)local_60,local_b8,local_c8,0xffffffff,
                                        (int)local_b0);
                          iVar55 = FUN_140011af0((longlong *)local_60,0x2e,(int)local_98,0,iVar55,
                                                 uVar18);
                          ppcVar41 = local_88;
                          ppcVar39 = local_60;
                        }
                        else {
                          do {
                            lVar38 = *plVar47;
                            plVar47 = (longlong *)(lVar38 + 0x28);
                          } while ((*(uint *)(lVar38 + 100) & 3) != 2);
                          uVar17 = *(ushort *)(lVar38 + 0x5e);
                          uVar32 = (uint)uVar17;
                          local_dc = uVar18;
                          uVar18 = FUN_140078720((longlong)ppcVar58,(uint)uVar17);
                          uVar52 = local_b8;
                          uVar56 = local_c8;
                          local_8c = uVar18;
                          local_7c = uVar32;
                          if (uVar17 != 0) {
                            uVar33 = 0;
                            do {
                              FUN_14007ac70((longlong *)local_60,uVar52,uVar56,
                                            (int)*(short *)(*(longlong *)(lVar38 + 8) + uVar33 * 2),
                                            uVar18 + (int)uVar33);
                              uVar33 = uVar33 + 1;
                            } while (uVar32 != uVar33);
                          }
                          uVar18 = local_7c;
                          uVar56 = local_dc;
                          if (local_dc == 0) {
                            iVar55 = 0;
LAB_1400a0695:
                            ppcVar39 = local_60;
                            pcVar34 = local_70;
                            ppcVar58 = local_78;
                            uVar56 = local_8c;
                            uVar19 = (int)local_b0;
                            FUN_140053550((longlong)local_60,0x5f,local_8c,uVar18,(int)local_b0);
                            FUN_140011af0((longlong *)ppcVar39,0x88,(int)local_98,uVar19,uVar56,
                                          local_7c);
                            if ((local_dc != 0) && (0 < (longlong)(int)*(uint *)(ppcVar39 + 0x13)))
                            {
                              *(undefined2 *)
                               (ppcVar39[0x12] +
                               (longlong)(int)*(uint *)(ppcVar39 + 0x13) * 0x18 + -0x16) = 0x10;
                            }
                            uVar18 = local_7c;
                          }
                          else {
                            iVar55 = FUN_140011af0((longlong *)local_60,0x1f,(int)local_98,0,
                                                   local_8c,local_7c);
                            ppcVar58 = local_78;
                            ppcVar39 = local_60;
                            pcVar34 = local_70;
                            if (-1 < (int)uVar56) goto LAB_1400a0695;
                          }
                          ppcVar41 = local_88;
                          ppcVar40 = local_f0;
                          uVar56 = local_c4;
                          if (uVar18 == 1) {
                            if (local_8c != 0) {
                              bVar13 = *(byte *)((longlong)ppcVar58 + 0x1f);
                              if ((ulonglong)bVar13 < 8) {
                                *(byte *)((longlong)ppcVar58 + 0x1f) = bVar13 + 1;
                                *(uint *)((longlong)ppcVar58 + (ulonglong)bVar13 * 4 + 200) =
                                     local_8c;
                              }
                            }
                          }
                          else if ((int)*(uint *)(ppcVar58 + 5) < (int)uVar18) {
                            *(uint *)(ppcVar58 + 5) = uVar18;
                            *(uint *)((longlong)ppcVar58 + 0x2c) = local_8c;
                          }
                        }
                      }
                      uVar18 = *(uint *)(ppcVar39 + 0x13);
                      lVar38 = (longlong)(int)uVar18;
                      if ((int)uVar18 < (int)*(uint *)((longlong)ppcVar39 + 0x9c)) {
                        *(uint *)(ppcVar39 + 0x13) = uVar18 + 1;
                        pcVar35 = ppcVar39[0x12];
                        *(undefined4 *)(pcVar35 + lVar38 * 0x18) = 0xc;
                        *(undefined4 *)(pcVar35 + lVar38 * 0x18 + 4) = local_e8._0_4_;
                        *(uint *)(pcVar35 + lVar38 * 0x18 + 8) = uVar56;
                        *(undefined4 *)(pcVar35 + lVar38 * 0x18 + 0xc) = 0;
                        *(undefined8 *)(pcVar35 + lVar38 * 0x18 + 0x10) = 0;
                      }
                      else {
                        FUN_1400535b0((longlong)ppcVar39,0xc,local_e8._0_4_,uVar56,0);
                        ppcVar39 = local_60;
                      }
                      ppcVar23 = local_d8;
                      if (iVar55 != 0) {
                        pcVar35 = (code *)&DAT_14011eb68;
                        if ((*ppcVar39)[99] == (code)0x0) {
                          iVar51 = *(uint *)(ppcVar39 + 0x13) - 1;
                          if (-1 < iVar55) {
                            iVar51 = iVar55;
                          }
                          pcVar35 = ppcVar39[0x12] + (longlong)iVar51 * 0x18;
                        }
                        *(uint *)(pcVar35 + 8) = *(uint *)(ppcVar39 + 0x13);
                      }
                      uVar19 = (int)local_a0;
                      if ((*(uint *)((longlong)local_100 + 0x44) & 2) != 0) {
                        uVar19 = 1;
                      }
                      local_a0 = (code **)CONCAT44(local_a0._4_4_,uVar19);
                      pcVar35 = local_100[0x76];
                      if (((byte)pcVar35[0x29] & 2) == 0) {
                        local_f8 = (code *)0x0;
                      }
                      else if ((uVar59 == 0) || (*(code **)(pcVar35 + 0x20) == local_f8)) {
                        local_f8 = *(code **)(pcVar35 + 0x20);
                        if (((*(byte *)(local_b8 + 0x30) & 0x80) != 0) &&
                           ((*(uint *)(local_f8 + 100) & 3) == 2)) {
                          local_f8 = (code *)0x0;
                        }
                      }
                      else {
                        local_f8 = (code *)0x0;
                      }
                      if ((*(uint *)((longlong)local_100 + 0x44) & 1) != 0) {
                        pcVar34[0x44] = (code)((byte)pcVar34[0x44] | 1);
                      }
                      FUN_140096800(local_100);
                      uVar18 = *(uint *)(ppcVar58 + 0x23);
                      if (uVar18 == 0) {
                        uVar18 = 0;
                      }
                      else {
                        pcVar35 = ppcVar58[2];
                        if ((int)uVar18 < 0) {
                          uVar18 = *(int *)(pcVar35 + 0x98) - 1;
                        }
                        puVar42 = &DAT_14011eb68;
                        if (*(char *)(*(longlong *)pcVar35 + 99) == '\0') {
                          puVar42 = (undefined1 *)
                                    ((longlong)(int)uVar18 * 0x18 + *(longlong *)(pcVar35 + 0x90));
                        }
                        uVar18 = *(uint *)(puVar42 + 8);
                      }
                      *(uint *)(ppcVar58 + 0x23) = uVar18;
                      ppcVar39 = local_c0;
                    }
                  }
                  if (ppcVar39 != (code **)0x0) {
                    FUN_14004fd70((longlong)local_a8,(char *)ppcVar39);
                  }
                }
              }
              uVar59 = uVar59 + 1;
            } while ((longlong)uVar59 < (longlong)(int)*(uint *)((longlong)ppcVar41 + 0x14));
            bVar63 = (int)local_a0 == 0;
            FUN_140090d70((longlong)ppcVar58);
            *(code **)(param_5 + 0x10) = local_f8;
            if (local_f8 != (code *)0x0) {
              param_5[2] = (int)local_d0;
            }
            ppcVar39 = local_120;
          }
          if (local_f0 != (code **)0x0) {
            local_f0[2] = (code *)0x0;
            FUN_14004fd70((longlong)local_a8,(char *)local_f0);
          }
          ppcVar58 = local_60;
          if ((*local_60)[99] == (code)0x0) {
            iVar55 = *(uint *)(local_60 + 0x13) - 1;
            if (-1 < local_114) {
              iVar55 = local_114;
            }
            pcVar22 = local_60[0x12] + (longlong)iVar55 * 0x18;
          }
          else {
            pcVar22 = (code *)&DAT_14011eb68;
          }
          *(uint *)(pcVar22 + 4) = *(uint *)(local_60 + 0x13);
          FUN_140074180((longlong)local_60,param_5[3]);
          ppcVar41 = (code **)(ulonglong)uVar56;
          FUN_14007a1f0((longlong)ppcVar58,uVar56);
          if (1 < (byte)pcVar34[0x40]) {
            FUN_140001fc0((longlong)local_a8,ppcVar23);
            ppcVar41 = ppcVar23;
          }
          if (bVar63) {
            FUN_1400aa080(param_5,(longlong *)ppcVar39);
            goto LAB_14009e7e4;
          }
          pcVar35 = pcVar22;
        }
        goto LAB_14009e7e6;
      }
      uVar17 = *(ushort *)(local_88 + 3);
      ppcVar41 = (code **)(ulonglong)uVar17;
      uVar1 = *(ushort *)((longlong)local_88 + 0x1a);
      if ((uVar43 & 0x20) == 0) {
        uVar33 = 0;
        ppcVar23 = (code **)0x0;
        ppcVar40 = ppcVar41;
      }
      else {
        uVar33 = (ulonglong)uVar1;
        ppcVar40 = (code **)(ulonglong)(uVar17 + 1);
        ppcVar23 = *(code ***)(local_88[7] + (longlong)ppcVar41 * 8);
      }
      uVar2 = *(ushort *)((longlong)local_88 + 0x1c);
      local_e8 = (code **)local_88[4];
      local_7c = param_5[2];
      local_f8 = (code *)0x0;
      local_c0 = ppcVar58;
      if ((uVar43 & 0x10) == 0) {
        local_b0 = 0;
        local_98 = (code **)0x0;
        local_b8 = uVar33;
        local_a8 = puVar45;
      }
      else {
        local_b8 = (ulonglong)uVar2;
        if ((uint)uVar2 < (uint)uVar33) {
          local_b8 = uVar33;
        }
        local_98 = *(code ***)(local_88[7] + (longlong)ppcVar40 * 8);
        local_a8 = puVar45;
        if ((*(byte *)((longlong)local_98 + 0x13) & 1) != 0) {
          uVar56 = *(int *)(param_1 + 7) + 1;
          uVar52 = (ulonglong)uVar56;
          *(uint *)(param_1 + 7) = uVar56;
          param_5[0xb] = uVar56;
          FUN_1400534d0((longlong)local_60,0x46,1,uVar56);
          param_5[0xc] = *(uint *)(ppcVar39 + 0x13);
          iVar55 = param_5[0xb];
          param_5[0xb] = iVar55 * 2;
          param_5[0xb] = (local_e8[7][(longlong)ppcVar41] == (code)0x1 ^ (uint)local_c0) +
                         iVar55 * 2;
        }
        if (ppcVar23 == (code **)0x0) {
          lVar38 = (longlong)*(short *)(local_e8[1] + (longlong)ppcVar41 * 2);
          if (lVar38 < 0) {
            lVar25 = lVar38;
            if (*(short *)(local_e8[1] + (longlong)ppcVar41 * 2) == -2) goto LAB_1400a08ba;
          }
          else {
            lVar25 = lVar38 * 3;
            if ((*(byte *)(*(longlong *)(local_e8[3] + 8) + 8 + lVar38 * 0x18) & 0xf) == 0) {
LAB_1400a08ba:
              local_b0 = CONCAT71((int7)((ulonglong)lVar25 >> 8),1);
              goto LAB_14009f1ac;
            }
          }
        }
        local_b0 = 0;
      }
LAB_14009f1ac:
      ppcVar39 = local_88;
      if (((ulonglong)local_88[5] & 0x80030) == 0x80000) {
        uVar56 = *(int *)(local_78 + 7) + 1;
        *(uint *)(local_78 + 7) = uVar56;
        param_5[9] = uVar56;
        local_a0 = ppcVar23;
        if (*param_5 != 0) {
          uVar52 = (ulonglong)uVar56;
          FUN_1400534d0((longlong)local_60,0x46,0,uVar56);
        }
        iVar55 = *(int *)((longlong)local_78 + 0x44) + -1;
        *(int *)((longlong)local_78 + 0x44) = iVar55;
        param_5[10] = iVar55;
        local_b8 = 1;
        local_b0 = 1;
        ppcVar23 = local_a0;
        local_f8 = (code *)(ulonglong)uVar56;
      }
      ppcVar58 = local_78;
      if (uVar17 < *(ushort *)(local_e8 + 0xc)) {
        local_dc = CONCAT22(local_dc._2_2_,uVar2);
        if ((local_e8[7][(longlong)ppcVar41] != (code)0x0) == (bool)((byte)uVar59 & 1))
        goto LAB_14009f374;
        local_8c = (uint)(byte)uVar1;
        local_c4 = CONCAT31(local_c4._1_3_,(char)local_b0 == '\0');
        local_b0 = 0;
        ppcVar40 = ppcVar23;
      }
      else {
LAB_14009f374:
        local_c4 = CONCAT31(local_c4._1_3_,1);
        local_8c = (uint)uVar2;
        local_dc = CONCAT22(local_dc._2_2_,uVar1);
        ppcVar40 = local_98;
        local_98 = ppcVar23;
      }
      local_d8 = ppcVar41;
      if ((0 < (int)param_4) && ((*(byte *)((longlong)ppcVar39 + 0x2a) & 0x10) != 0)) {
        FUN_140073be0((longlong)local_60,0x86,local_7c);
      }
      pcVar35 = *ppcVar58;
      pcVar22 = ppcVar58[2];
      local_100 = *(code ***)(param_5 + 0x14);
      local_d0 = (ulonglong)*(ushort *)((longlong)local_100 + 0x18);
      uVar17 = *(ushort *)((longlong)local_100 + 0x2e);
      ppcVar39 = *(code ***)((longlong)local_100 + 0x20);
      iVar55 = *(int *)(ppcVar58 + 7);
      uVar56 = (int)local_b8 + (uint)*(ushort *)((longlong)local_100 + 0x18);
      local_b8 = (ulonglong)uVar56;
      *(uint *)(ppcVar58 + 7) = uVar56 + iVar55;
      ppcVar41 = (code **)FUN_1400aaca0((longlong)pcVar35,(longlong)ppcVar39,local_d0,uVar52);
      local_f0 = ppcVar40;
      if (ppcVar41 == (code **)0x0) {
LAB_14009f452:
        ppcVar41 = ppcVar39;
        local_a0 = (code **)0x0;
      }
      else {
        lVar38 = FUN_1400d1d60((longlong)ppcVar41);
        ppcVar58 = (code **)(lVar38 + 1);
        if (pcVar35 == (code *)0x0) {
          local_a0 = (code **)FUN_140002c10((longlong)ppcVar58);
        }
        else {
          ppcVar39 = ppcVar58;
          local_a0 = (code **)FUN_14001cfd0((longlong)pcVar35,(ulonglong)ppcVar58);
        }
        if (local_a0 == (code **)0x0) goto LAB_14009f452;
        FUN_1400d2d90(local_a0,ppcVar41,(ulonglong)ppcVar58);
      }
      uVar56 = iVar55 + 1;
      uVar59 = (ulonglong)uVar56;
      uVar18 = (uint)uVar17;
      pcVar34 = local_70;
      if (uVar17 != 0) {
        iVar51 = param_5[2];
        uVar32 = 0;
        FUN_140053550((longlong)pcVar22,0x49,0,uVar56,iVar55 + uVar18);
        bVar63 = (uint)local_c0 == 0;
        FUN_140073be0((longlong)pcVar22,bVar63 * '\x04' + '\"',iVar51);
        uVar19 = FUN_140073c50((longlong)pcVar22,0xb);
        local_108 = (longlong *)CONCAT44(local_108._4_4_,uVar19);
        iVar55 = FUN_140011af0((longlong *)pcVar22,bVar63 * '\x03' + '\x17',iVar51,0,uVar56,uVar18);
        pcVar34 = local_70;
        param_5[5] = iVar55;
        if (*(char *)(*(longlong *)pcVar22 + 99) == '\0') {
          iVar55 = *(int *)(pcVar22 + 0x98) + -1;
          if (-1 < (int)local_108) {
            iVar55 = (int)local_108;
          }
          puVar42 = (undefined1 *)((longlong)iVar55 * 0x18 + *(longlong *)(pcVar22 + 0x90));
        }
        else {
          puVar42 = &DAT_14011eb68;
        }
        *(int *)(puVar42 + 8) = *(int *)(pcVar22 + 0x98);
        do {
          iVar55 = *(int *)(pcVar22 + 0x98);
          lVar38 = (longlong)iVar55;
          if (iVar55 < *(int *)(pcVar22 + 0x9c)) {
            *(int *)(pcVar22 + 0x98) = iVar55 + 1;
            ppcVar41 = *(code ***)(pcVar22 + 0x90);
            *(uint *)(ppcVar41 + lVar38 * 3) = 0x5c;
            *(int *)((longlong)ppcVar41 + lVar38 * 0x18 + 4) = iVar51;
            *(uint *)(ppcVar41 + lVar38 * 3 + 1) = uVar32;
            *(uint *)((longlong)ppcVar41 + lVar38 * 0x18 + 0xc) = uVar56 + uVar32;
            ppcVar41[lVar38 * 3 + 2] = (code *)0x0;
          }
          else {
            ppcVar41 = (code **)0x5c;
            FUN_1400535b0((longlong)pcVar22,0x5c,iVar51,uVar32,uVar56 + uVar32);
          }
          uVar32 = uVar32 + 1;
        } while (uVar18 != uVar32);
      }
      puVar45 = local_a8;
      if (uVar17 < (ushort)local_d0) {
        uVar52 = (ulonglong)uVar18;
        do {
          ppcVar58 = local_78;
          ppcVar39 = *(code ***)(*(longlong *)((longlong)local_100 + 0x38) + uVar52 * 8);
          iVar55 = (int)uVar59;
          uVar56 = (uint)uVar52;
          uVar32 = iVar55 + uVar56;
          uVar33 = uVar52 & 0xffffffff;
          ppcVar41 = ppcVar39;
          piVar49 = param_5;
          uVar18 = FUN_1400a9460((ulonglong *)local_78,(longlong *)ppcVar39,param_5,uVar56,
                                 (uint)local_c0,uVar32);
          if (uVar18 != uVar32) {
            if ((int)local_b8 == 1) {
              if (iVar55 == 0) {
                uVar59 = (ulonglong)uVar18;
              }
              else {
                bVar13 = *(byte *)((longlong)ppcVar58 + 0x1f);
                if ((ulonglong)bVar13 < 8) {
                  ppcVar41 = (code **)(ulonglong)(bVar13 + 1);
                  *(char *)((longlong)ppcVar58 + 0x1f) = (char)(bVar13 + 1);
                  *(int *)((longlong)ppcVar58 + (ulonglong)bVar13 * 4 + 200) = iVar55;
                  uVar59 = (ulonglong)uVar18;
                }
                else {
                  uVar59 = (ulonglong)uVar18;
                }
              }
            }
            else {
              iVar55 = *(int *)(pcVar22 + 0x98);
              piVar49 = (int *)(longlong)iVar55;
              if (iVar55 < *(int *)(pcVar22 + 0x9c)) {
                *(int *)(pcVar22 + 0x98) = iVar55 + 1;
                ppcVar41 = *(code ***)(pcVar22 + 0x90);
                *(uint *)(ppcVar41 + (longlong)piVar49 * 3) = 0x4e;
                *(uint *)((longlong)ppcVar41 + (longlong)piVar49 * 0x18 + 4) = uVar18;
                *(uint *)(ppcVar41 + (longlong)piVar49 * 3 + 1) = uVar32;
                pbVar48 = (byte *)((longlong)ppcVar41 + (longlong)piVar49 * 0x18 + 0xc);
                pbVar48[0] = 0;
                pbVar48[1] = 0;
                pbVar48[2] = 0;
                pbVar48[3] = 0;
                ppcVar41[(longlong)piVar49 * 3 + 2] = (code *)0x0;
              }
              else {
                ppcVar41 = (code **)0x4e;
                piVar49 = (int *)(ulonglong)uVar18;
                uVar33 = (ulonglong)uVar32;
                FUN_1400535b0((longlong)pcVar22,0x4e,uVar18,uVar32,0);
              }
            }
          }
          pcVar34 = local_70;
          ppcVar58 = local_78;
          if ((*(ushort *)((longlong)ppcVar39 + 0x14) & 1) != 0) {
            if ((local_a0 != (code **)0x0) && ((*(uint *)(*ppcVar39 + 4) & 0x800) != 0))
            goto LAB_14009f7a2;
            goto switchD_14009f9ba_caseD_9b;
          }
          if ((*(ushort *)((longlong)ppcVar39 + 0x14) & 0x100) != 0)
          goto switchD_14009f9ba_caseD_9b;
          pbVar48 = *(byte **)(*ppcVar39 + 0x18);
          if ((*(byte *)((longlong)ppcVar39 + 0x13) & 8) == 0) {
            pbVar26 = pbVar48;
            while( true ) {
              bVar13 = *pbVar26;
              piVar49 = (int *)(ulonglong)(bVar13 - 0xac);
              if (1 < bVar13 - 0xac) break;
              pbVar26 = *(byte **)(pbVar26 + 0x10);
            }
            if (bVar13 == 0xaf) {
              bVar13 = pbVar26[2];
            }
            ppcVar41 = (code **)(ulonglong)(bVar13 - 0x98);
            if (((2 < bVar13 - 0x98) && (bVar13 != 0x74)) &&
               (((bVar13 != 0xa6 ||
                 (((pbVar26[6] & 0x10) != 0 || (*(longlong *)(pbVar26 + 0x40) == 0)))) ||
                ((-1 < (longlong)*(short *)(pbVar26 + 0x30) &&
                 ((lVar38 = *(longlong *)(*(longlong *)(pbVar26 + 0x40) + 8), lVar38 != 0 &&
                  ((*(byte *)(lVar38 + 8 + (longlong)*(short *)(pbVar26 + 0x30) * 0x18) & 0xf) == 0)
                  ))))))) {
              uVar56 = (int)uVar59 + uVar56;
              piVar49 = (int *)(ulonglong)uVar56;
              uVar18 = param_5[3];
              uVar33 = (ulonglong)uVar18;
              iVar55 = *(int *)(pcVar22 + 0x98);
              lVar38 = (longlong)iVar55;
              if (iVar55 < *(int *)(pcVar22 + 0x9c)) {
                ppcVar41 = (code **)(ulonglong)(iVar55 + 1U);
                *(uint *)(pcVar22 + 0x98) = iVar55 + 1U;
                lVar25 = *(longlong *)(pcVar22 + 0x90);
                *(undefined4 *)(lVar25 + lVar38 * 0x18) = 0x32;
                *(uint *)(lVar25 + 4 + lVar38 * 0x18) = uVar56;
                *(uint *)(lVar25 + 8 + lVar38 * 0x18) = uVar18;
                *(undefined4 *)(lVar25 + 0xc + lVar38 * 0x18) = 0;
                *(undefined8 *)(lVar25 + 0x10 + lVar38 * 0x18) = 0;
              }
              else {
                ppcVar41 = (code **)0x32;
                FUN_1400535b0((longlong)pcVar22,0x32,uVar56,uVar18,0);
              }
            }
          }
          puVar45 = local_a8;
          if (((*ppcVar58)[99] != (code)0x0) || (*(int *)(local_78 + 6) != 0))
          goto switchD_14009f9ba_caseD_9b;
          bVar13 = *(byte *)((longlong)local_a0 + uVar52);
          puVar27 = FUN_14007bd30((char *)pbVar48,ppcVar41,piVar49,uVar33);
          bVar14 = (byte)puVar27;
          if (((char)bVar13 < 'A') || ((char)bVar14 < 'A')) {
            if ((char)bVar14 < 'A') {
              bVar14 = bVar13;
            }
            if (((bVar14 & 0xbf) != 1) && (bVar13 != 0x41)) goto LAB_14009f967;
            goto LAB_14009f7a2;
          }
          bVar63 = bVar13 < 0x43 && bVar14 < 0x43 || bVar13 == 0x41;
          ppcVar41 = (code **)CONCAT71((int7)((ulonglong)ppcVar41 >> 8),bVar63);
          if (bVar63) goto LAB_14009f7a2;
LAB_14009f967:
          uVar17 = 0;
          for (; bVar14 = *pbVar48, bVar14 - 0xac < 2; pbVar48 = *(byte **)(pbVar48 + 0x10)) {
            if (bVar14 == 0xac) {
              uVar17 = 1;
            }
          }
          if (bVar14 == 0xaf) {
            bVar14 = pbVar48[2];
          }
          ppcVar41 = (code **)(ulonglong)(bVar14 - 0x98);
          switch(ppcVar41) {
          case (code **)0x0:
          case (code **)0x2:
            uVar17 = (ushort)('B' < (char)bVar13);
            goto LAB_14009f9fa;
          case (code **)0x1:
            uVar17 = uVar17 ^ 1;
LAB_14009f9fa:
            if (uVar17 != 0) {
LAB_14009f7a2:
              *(byte *)((longlong)local_a0 + uVar52) = 0x41;
            }
            break;
          case (code **)0x3:
          case (code **)0x4:
          case (code **)0x5:
          case (code **)0x6:
          case (code **)0x7:
          case (code **)0x8:
          case (code **)0x9:
          case (code **)0xa:
          case (code **)0xb:
          case (code **)0xc:
          case (code **)0xd:
            break;
          case (code **)0xe:
            if ('B' < (char)bVar13) {
              uVar17 = *(ushort *)(pbVar48 + 0x30) >> 0xf;
              goto LAB_14009f9fa;
            }
            break;
          default:
            if (bVar14 == 0x74) {
              uVar17 = (ushort)(bVar13 == 0x42 && uVar17 == 0);
              goto LAB_14009f9fa;
            }
          }
switchD_14009f9ba_caseD_9b:
          uVar52 = uVar52 + 1;
        } while (uVar52 != local_d0);
      }
      ppcVar58 = local_98;
      ppcVar39 = local_d8;
      pcVar35 = local_f8;
      local_100 = (code **)0x0;
      if ((local_a0 != (code **)0x0) && ((ushort)local_8c != 0)) {
        ppcVar41 = (code **)((longlong)local_a0 + (longlong)local_d8);
        local_100 = (code **)FUN_14000e260((longlong)puVar45,ppcVar41);
      }
      piVar49 = param_5 + 10;
      if ((int)pcVar35 == 0) {
        piVar49 = param_5 + 4;
      }
      plVar47 = (longlong *)0x1;
      uVar56 = 1;
      if (ppcVar58 != (code **)0x0) {
        uVar56 = (uint)((*(byte *)((longlong)ppcVar58 + 0x14) & 0x28) != 0);
      }
      if (local_f0 != (code **)0x0) {
        plVar47 = (longlong *)(ulonglong)((*(byte *)((longlong)local_f0 + 0x14) & 0x28) != 0);
      }
      local_b8 = CONCAT44(local_b8._4_4_,*piVar49);
      bVar63 = ppcVar39 != (code **)0x0;
      uVar18 = (uint)ppcVar39;
      iVar55 = (int)uVar59;
      local_f8 = pcVar35;
      local_d0 = uVar59;
      if (ppcVar58 == (code **)0x0) {
        if ((char)local_b0 != '\0') {
          uVar56 = 0;
          ppcVar41 = (code **)0x49;
          FUN_1400534d0((longlong)local_60,0x49,0,iVar55 + uVar18);
          uVar18 = uVar18 + 1;
          local_b0 = 1;
          goto joined_r0x00014009fb39;
        }
        if ((int)pcVar35 == 0) {
          local_b0 = 0;
        }
        else {
          local_b0 = 0;
          ppcVar41 = (code **)0x49;
          FUN_1400534d0((longlong)local_60,0x49,0,iVar55 + uVar18);
          uVar18 = uVar18 + 1;
          bVar63 = true;
        }
      }
      else {
        ppcVar39 = *(code ***)(*ppcVar58 + 0x18);
        uVar59 = (ulonglong)(ushort)local_dc;
        uVar43 = local_dc & 0xffff;
        uVar32 = local_dc & 0xffff;
        ppcVar41 = ppcVar39;
        FUN_1400a9e30((ulonglong *)local_78,(byte *)ppcVar39,iVar55 + uVar18,uVar32);
        ppcVar23 = local_a0;
        uVar17 = *(ushort *)((longlong)ppcVar58 + 0x12);
        if ((uVar17 & 0x100) != 0) {
          if ((*local_60)[99] == (code)0x0) {
            pcVar35 = local_60[0x12] + (longlong)(int)*(uint *)(local_60 + 0x13) * 0x18 + -0x18;
          }
          else {
            pcVar35 = (code *)&DAT_14011eb68;
          }
          uVar37 = param_5[0xb];
          *(uint *)(pcVar35 + 0xc) = uVar37 >> 1;
          uVar37 = uVar37 & 1;
          ppcVar41 = (code **)(ulonglong)uVar37;
          *(short *)(pcVar35 + 2) = (short)uVar37;
        }
        if ((-1 < (char)uVar17) &&
           (bVar63 = FUN_14007eb90((byte *)ppcVar39), (int)CONCAT71(extraout_var,bVar63) != 0)) {
          ppcVar41 = (code **)0x32;
          uVar59 = local_b8 & 0xffffffff;
          FUN_1400534d0((longlong)local_60,0x32,iVar55 + uVar18,(int)local_b8);
        }
        if (ppcVar23 != (code **)0x0) {
          ppcVar41 = (code **)(ulonglong)uVar43;
          FUN_1400aa150((byte *)ppcVar39,uVar43,(uint *)((longlong)ppcVar23 + (longlong)local_d8),
                        uVar59);
        }
        pcVar34 = local_70;
        bVar13 = *(byte *)ppcVar39;
        if (bVar13 == 0xaf) {
          bVar13 = *(byte *)((longlong)ppcVar39 + 2);
        }
        uVar18 = uVar32 + (int)local_d8;
        if (bVar13 == 0xb0) {
LAB_14009ff8c:
          if (*(int *)ppcVar39[4] < 2) goto LAB_14009ff96;
          uVar56 = 1;
        }
        else {
          if (bVar13 == 0x89) {
            ppcVar39 = (code **)ppcVar39[4];
            goto LAB_14009ff8c;
          }
LAB_14009ff96:
          ppcVar41 = local_98;
          FUN_1400aa080(param_5,(longlong *)local_98);
        }
        local_b0 = 0;
        ppcVar39 = local_d8;
joined_r0x00014009fb39:
        bVar63 = true;
      }
      if (local_a0 != (code **)0x0) {
        uVar32 = uVar18 - (int)local_b0;
        if (0 < (int)uVar32) {
          iVar55 = uVar32 + 1;
          uVar59 = local_d0 & 0xffffffff;
          ppcVar58 = local_a0;
          ppcVar41 = (code **)(ulonglong)uVar32;
          do {
            if ('A' < (char)*(byte *)ppcVar58) {
              uVar19 = 1;
              if ((uint)ppcVar41 < 2) goto LAB_1400a08cb;
              pbVar48 = (byte *)((longlong)(ulonglong)uVar32 + (longlong)local_a0);
              goto LAB_1400a004d;
            }
            uVar59 = (ulonglong)((int)uVar59 + 1);
            ppcVar58 = (code **)((longlong)ppcVar58 + 1);
            ppcVar41 = (code **)((longlong)ppcVar41 + -1);
            iVar55 = iVar55 + -1;
          } while (1 < iVar55);
        }
      }
      goto LAB_1400a08ee;
    }
    ppcVar41 = (code **)0x0;
    bVar63 = (uVar43 & 0x20) != 0;
    if (bVar63) {
      ppcVar41 = *(code ***)local_88[7];
    }
    if ((uVar43 & 0x10) == 0) {
      ppcVar39 = (code **)0x0;
    }
    else {
      ppcVar39 = *(code ***)(local_88[7] + (ulonglong)bVar63 * 8);
    }
    ppcVar58 = ppcVar39;
    if ((uVar59 & 1) == 0) {
      ppcVar58 = ppcVar41;
      ppcVar41 = ppcVar39;
    }
    if (ppcVar58 == (code **)0x0) {
      uVar43 = (uint)((uVar59 & 1) == 0) * 4 + 0x22;
      ppcVar39 = (code **)(ulonglong)uVar43;
      uVar32 = *(uint *)(local_60 + 0x13);
      lVar38 = (longlong)(int)uVar32;
      cVar15 = SUB41(uVar43,0);
      if ((int)uVar32 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
        pcVar22 = (code *)(ulonglong)(uVar32 + 1);
        *(uint *)(local_60 + 0x13) = uVar32 + 1;
        pcVar50 = local_60[0x12];
        pcVar50[lVar38 * 0x18] = cVar15;
        *(undefined2 *)(pcVar50 + lVar38 * 0x18 + 2) = 0;
        *(uint *)(pcVar50 + lVar38 * 0x18 + 4) = uVar56;
        *(uint *)(pcVar50 + lVar38 * 0x18 + 8) = uVar3;
        *(undefined4 *)(pcVar50 + lVar38 * 0x18 + 0xc) = 0;
        *(undefined8 *)(pcVar50 + lVar38 * 0x18 + 0x10) = 0;
        pcVar50[lVar38 * 0x18 + 1] = (code)0x0;
      }
      else {
        pcVar22 = pcVar35;
        FUN_1400535b0((longlong)local_60,cVar15,uVar56,uVar3,0);
      }
    }
    else {
      pcVar34 = *ppcVar58;
      pbVar48 = *(byte **)(pcVar34 + 0x18);
      bVar13 = *pbVar48;
      if (bVar13 == 0xaf) {
        bVar13 = pbVar48[2];
      }
      pbVar26 = pbVar48;
      local_88 = ppcVar41;
      if (bVar13 == 0xb0) {
LAB_14009ed18:
        if (**(int **)(pbVar26 + 0x20) < 2) goto LAB_14009ed25;
        if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
          uVar32 = *(int *)(param_1 + 7) + 1;
          *(uint *)(param_1 + 7) = uVar32;
        }
        else {
          bVar13 = *(char *)((longlong)param_1 + 0x1f) - 1;
          *(byte *)((longlong)param_1 + 0x1f) = bVar13;
          uVar32 = *(uint *)((longlong)param_1 + (ulonglong)bVar13 * 4 + 200);
        }
        local_198 = (code *)CONCAT44(local_198._4_4_,uVar32);
        FUN_1400a9e30((ulonglong *)param_1,pbVar48,uVar32,1);
        cVar15 = (code)((char)*pcVar34 + 1U & 2);
        lVar38 = 1;
      }
      else {
        if (bVar13 == 0x89) {
          pbVar26 = *(byte **)(pbVar48 + 0x20);
          goto LAB_14009ed18;
        }
LAB_14009ed25:
        uVar32 = FUN_140077c70((longlong *)param_1,pbVar48,(int *)&local_198);
        FUN_1400aa080(param_5,(longlong *)ppcVar58);
        cVar15 = *pcVar34;
        lVar38 = -0x36;
      }
      ppcVar41 = local_88;
      bVar13 = (&DAT_140105d24)[lVar38 + (ulonglong)(byte)cVar15];
      uVar43 = *(uint *)(local_60 + 0x13);
      pcVar22 = (code *)(longlong)(int)uVar43;
      if ((int)uVar43 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
        *(uint *)(local_60 + 0x13) = uVar43 + 1;
        ppcVar39 = (code **)local_60[0x12];
        *(byte *)(ppcVar39 + (longlong)pcVar22 * 3) = bVar13;
        pbVar48 = (byte *)((longlong)ppcVar39 + (longlong)pcVar22 * 0x18 + 2);
        pbVar48[0] = 0;
        pbVar48[1] = 0;
        *(uint *)((longlong)ppcVar39 + (longlong)pcVar22 * 0x18 + 4) = uVar56;
        *(uint *)(ppcVar39 + (longlong)pcVar22 * 3 + 1) = uVar18;
        *(uint *)((longlong)ppcVar39 + (longlong)pcVar22 * 0x18 + 0xc) = uVar32;
        ppcVar39[(longlong)pcVar22 * 3 + 2] = (code *)0x0;
        *(byte *)((longlong)ppcVar39 + (longlong)pcVar22 * 0x18 + 1) = 0;
      }
      else {
        ppcVar39 = (code **)(ulonglong)bVar13;
        pcVar22 = pcVar35;
        FUN_1400535b0((longlong)local_60,bVar13,uVar56,uVar18,uVar32);
      }
      param_1 = local_78;
      pcVar34 = local_70;
      if ((int)local_198 != 0) {
        bVar13 = *(byte *)((longlong)local_78 + 0x1f);
        if ((ulonglong)bVar13 < 8) {
          ppcVar39 = (code **)(ulonglong)(bVar13 + 1);
          *(byte *)((longlong)local_78 + 0x1f) = (byte)(bVar13 + 1);
          *(int *)((longlong)local_78 + (ulonglong)bVar13 * 4 + 200) = (int)local_198;
        }
      }
    }
    if (ppcVar41 == (code **)0x0) {
      uVar18 = *(uint *)(local_60 + 0x13);
      *(byte *)((longlong)param_5 + 0x35) = (byte)uVar60 ^ 5;
      param_5[0xe] = uVar56;
      param_5[0xf] = uVar18;
      goto LAB_14009e7e4;
    }
    pcVar34 = *ppcVar41;
    uVar32 = *(int *)(param_1 + 7) + 1;
    *(uint *)(param_1 + 7) = uVar32;
    FUN_1400a9e30((ulonglong *)param_1,*(byte **)(pcVar34 + 0x18),uVar32,1);
    pcVar22 = *(code **)(pcVar34 + 0x18);
    cVar15 = *pcVar22;
    cVar36 = cVar15;
    if (cVar15 == (code)0xaf) {
      cVar36 = pcVar22[2];
    }
    pcVar50 = pcVar22;
    if (cVar36 == (code)0xb0) {
LAB_14009fcc2:
      if (**(int **)(pcVar50 + 0x20) < 2) goto LAB_14009fccb;
LAB_14009fd0b:
      uVar43 = uVar60 * 2 + 0x36;
    }
    else {
      if (cVar36 == (code)0x89) {
        pcVar50 = *(code **)(pcVar22 + 0x20);
        goto LAB_14009fcc2;
      }
LAB_14009fccb:
      if ((*pcVar34 != (code)0x38) && (*pcVar34 != (code)0x36)) goto LAB_14009fd0b;
      uVar43 = (uint)((uVar59 & 1) == 0) * 2 + 0x37;
    }
    if (cVar15 == (code)0xaf) {
      cVar15 = pcVar22[2];
    }
    if (cVar15 == (code)0xb0) {
LAB_14009fd38:
      if (**(int **)(pcVar22 + 0x20) < 2) goto LAB_14009fd41;
    }
    else {
      pcVar50 = (code *)(ulonglong)(byte)cVar15;
      if (cVar15 == (code)0x89) {
        pcVar22 = *(code **)(pcVar22 + 0x20);
        goto LAB_14009fd38;
      }
LAB_14009fd41:
      FUN_1400aa080(param_5,(longlong *)ppcVar41);
    }
    uVar37 = *(uint *)(local_60 + 0x13);
    lVar38 = (longlong)(int)uVar37;
    *(byte *)((longlong)param_5 + 0x35) = (byte)uVar60 ^ 5;
    param_5[0xe] = uVar56;
    param_5[0xf] = uVar37;
    iVar55 = *(int *)(param_1 + 7) + 1;
    *(int *)(param_1 + 7) = iVar55;
    if ((int)uVar37 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
      *(uint *)(local_60 + 0x13) = uVar37 + 1;
      pcVar35 = local_60[0x12];
      *(undefined4 *)(pcVar35 + lVar38 * 0x18) = 0x85;
      *(uint *)(pcVar35 + lVar38 * 0x18 + 4) = uVar56;
      *(int *)(pcVar35 + lVar38 * 0x18 + 8) = iVar55;
      *(undefined4 *)(pcVar35 + lVar38 * 0x18 + 0xc) = 0;
      *(undefined8 *)(pcVar35 + lVar38 * 0x18 + 0x10) = 0;
      pcVar35 = pcVar50;
    }
    else {
      ppcVar41 = (code **)0x85;
      FUN_1400535b0((longlong)local_60,0x85,uVar56,iVar55,0);
    }
    ppcVar39 = local_60;
    uVar56 = *(uint *)(local_60 + 0x13);
    lVar38 = (longlong)(int)uVar56;
    if ((int)uVar56 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
      *(uint *)(local_60 + 0x13) = uVar56 + 1;
      pcVar34 = local_60[0x12];
      pcVar34[lVar38 * 0x18] = SUB41(uVar43,0);
      *(undefined2 *)(pcVar34 + lVar38 * 0x18 + 2) = 0;
      *(uint *)(pcVar34 + lVar38 * 0x18 + 4) = uVar32;
      *(uint *)(pcVar34 + lVar38 * 0x18 + 8) = uVar18;
      *(int *)(pcVar34 + lVar38 * 0x18 + 0xc) = iVar55;
      *(undefined8 *)(pcVar34 + lVar38 * 0x18 + 0x10) = 0;
      pcVar34[lVar38 * 0x18 + 1] = (code)0x0;
    }
    else {
      ppcVar41 = (code **)(ulonglong)uVar43;
      pcVar35 = (code *)(ulonglong)uVar32;
      FUN_1400535b0((longlong)local_60,SUB41(uVar43,0),uVar32,uVar18,iVar55);
    }
    lVar38 = (longlong)(int)*(uint *)(ppcVar39 + 0x13);
    puVar44 = local_68;
    pcVar34 = local_70;
    if (0 < lVar38) {
      *(undefined2 *)(ppcVar39[0x12] + lVar38 * 0x18 + -0x16) = 0x53;
    }
  }
  else {
    uVar17 = *(ushort *)((longlong)local_88 + 0x2c);
    uVar59 = (ulonglong)uVar17;
    iVar55 = uVar17 + 2;
    if (*(int *)(param_1 + 5) < iVar55) {
      uVar18 = *(int *)(param_1 + 7) + 1;
      *(int *)(param_1 + 7) = iVar55 + *(int *)(param_1 + 7);
    }
    else {
      uVar18 = *(uint *)((longlong)param_1 + 0x2c);
      *(uint *)((longlong)param_1 + 0x2c) = iVar55 + uVar18;
      *(int *)(param_1 + 5) = *(int *)(param_1 + 5) - iVar55;
    }
    local_c0 = (code **)(ulonglong)uVar18;
    iVar55 = param_5[3];
    uVar32 = (uint)uVar17;
    local_a8 = puVar45;
    if (uVar59 != 0) {
      uVar52 = 0;
      do {
        plVar47 = *(longlong **)(local_88[7] + uVar52 * 8);
        if (plVar47 != (longlong *)0x0) {
          uVar43 = uVar18 + 2 + (uint)uVar52;
          if ((*(byte *)((longlong)plVar47 + 0x14) & 1) == 0) {
            FUN_1400a9e30((ulonglong *)local_78,*(byte **)(*plVar47 + 0x18),uVar43,1);
          }
          else {
            FUN_1400a9460((ulonglong *)local_78,plVar47,param_5,(uint)uVar52,uVar37 & 1,uVar43);
            iVar55 = param_5[4];
          }
        }
        uVar52 = uVar52 + 1;
      } while (uVar32 != uVar52);
    }
    uVar18 = *(uint *)(local_88 + 3);
    uVar43 = *(uint *)(local_60 + 0x13);
    lVar38 = (longlong)(int)uVar43;
    iVar51 = (int)local_c0;
    if ((int)uVar43 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
      *(uint *)(local_60 + 0x13) = uVar43 + 1;
      pcVar34 = local_60[0x12];
      *(undefined4 *)(pcVar34 + lVar38 * 0x18) = 0x46;
      *(uint *)(pcVar34 + lVar38 * 0x18 + 4) = uVar18;
      *(int *)(pcVar34 + lVar38 * 0x18 + 8) = iVar51;
      *(undefined4 *)(pcVar34 + lVar38 * 0x18 + 0xc) = 0;
      *(undefined8 *)(pcVar34 + lVar38 * 0x18 + 0x10) = 0;
    }
    else {
      FUN_1400535b0((longlong)local_60,0x46,uVar18,iVar51,0);
    }
    pcVar34 = local_70;
    puVar45 = local_a8;
    uVar43 = iVar51 + 1;
    local_a8 = (undefined *)(ulonglong)uVar43;
    uVar18 = *(uint *)(local_60 + 0x13);
    lVar38 = (longlong)(int)uVar18;
    if ((int)uVar18 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
      *(uint *)(local_60 + 0x13) = uVar18 + 1;
      pcVar22 = local_60[0x12];
      *(undefined4 *)(pcVar22 + lVar38 * 0x18) = 0x46;
      *(uint *)(pcVar22 + lVar38 * 0x18 + 4) = uVar32;
      *(uint *)(pcVar22 + lVar38 * 0x18 + 8) = uVar43;
      *(undefined4 *)(pcVar22 + lVar38 * 0x18 + 0xc) = 0;
      *(undefined8 *)(pcVar22 + lVar38 * 0x18 + 0x10) = 0;
    }
    else {
      FUN_1400535b0((longlong)local_60,0x46,uVar32,uVar43,0);
      iVar51 = (int)local_c0;
    }
    ppcVar39 = local_88;
    iVar57 = 0;
    ppcVar41 = (code **)0x9;
    FUN_140073cc0((longlong *)local_60,9,uVar56,iVar55,iVar51,(longlong *)local_88[4],
                  -(uint)(*(byte *)((longlong)local_88 + 0x1c) == 0) | 0xfffffff9);
    puVar4 = local_a8;
    *(byte *)((longlong)ppcVar39 + 0x1c) = 0;
    if (puVar45[99] != '\0') {
      ppcVar39[4] = (code *)0x0;
    }
    param_5[0xe] = uVar56;
    uVar31 = 0xb3;
    if (pcVar34[0x42] == (code)0x0) {
      uVar31 = 0x3e;
    }
    *(undefined1 *)((longlong)param_5 + 0x35) = uVar31;
    param_5[0xf] = *(uint *)(local_60 + 0x13);
    if ((*(byte *)((longlong)ppcVar39 + 0x29) & 8) != 0) {
      iVar57 = param_5[0x10];
    }
    puVar44 = local_68;
    if (uVar59 != 0) {
      do {
        ppcVar58 = *(code ***)(ppcVar39[7] + uVar59 * 8 + -8);
        iVar55 = iVar57 + -1;
        if ((*(ushort *)((longlong)ppcVar58 + 0x14) & 1) != 0) {
          iVar57 = iVar55;
        }
        if (uVar59 < 0x11) {
          ppcVar41 = (code **)(ulonglong)*(ushort *)((longlong)ppcVar39 + 0x1e);
          uVar56 = (int)uVar59 - 1;
          pcVar35 = (code *)(ulonglong)(uVar56 & 0xff);
          if ((*(ushort *)((longlong)ppcVar39 + 0x1e) >> (uVar56 & 0x1f) & 1) == 0)
          goto LAB_14009e52d;
          FUN_1400aa080(param_5,(longlong *)ppcVar58);
          ppcVar41 = ppcVar58;
          puVar44 = local_68;
        }
        else {
LAB_14009e52d:
          if ((*(ushort *)((longlong)ppcVar58 + 0x14) & 1) != 0) {
            pbVar48 = *(byte **)(*ppcVar58 + 0x10);
            bVar13 = *pbVar48;
            if (bVar13 == 0xaf) {
              bVar13 = pbVar48[2];
            }
            if (bVar13 == 0xb0) {
LAB_14009e55a:
              ppcVar41 = (code **)(ulonglong)bVar13;
              if (**(int **)(pbVar48 + 0x20) != 1) goto LAB_14009e4fd;
            }
            else if (bVar13 == 0x89) {
              pbVar48 = *(byte **)(pbVar48 + 0x20);
              goto LAB_14009e55a;
            }
            if (puVar45[99] == '\0') {
              iVar55 = *(int *)(*(longlong *)(param_5 + 0x12) + 4 + (longlong)iVar55 * 0x14);
              if (iVar55 < 0) {
                iVar55 = *(uint *)(local_60 + 0x13) - 1;
              }
              pcVar34 = (code *)&DAT_14011eb68;
              if ((*local_60)[99] == (code)0x0) {
                pcVar34 = local_60[0x12] + (longlong)iVar55 * 0x18;
              }
              cVar15 = *pcVar34;
              uVar56 = *(uint *)(pcVar34 + 4);
              pcVar35 = (code *)(ulonglong)uVar56;
              uVar19 = *(undefined4 *)(pcVar34 + 8);
              uVar20 = *(undefined4 *)(pcVar34 + 0xc);
              uVar18 = *(uint *)(local_60 + 0x13);
              lVar38 = (longlong)(int)uVar18;
              if ((int)uVar18 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
                *(uint *)(local_60 + 0x13) = uVar18 + 1;
                pcVar34 = local_60[0x12];
                pcVar34[lVar38 * 0x18] = cVar15;
                *(undefined2 *)(pcVar34 + lVar38 * 0x18 + 2) = 0;
                *(uint *)(pcVar34 + lVar38 * 0x18 + 4) = uVar56;
                *(undefined4 *)(pcVar34 + lVar38 * 0x18 + 8) = uVar19;
                *(undefined4 *)(pcVar34 + lVar38 * 0x18 + 0xc) = uVar20;
                *(undefined8 *)(pcVar34 + lVar38 * 0x18 + 0x10) = 0;
                pcVar34[lVar38 * 0x18 + 1] = (code)0x0;
              }
              else {
                FUN_1400535b0((longlong)local_60,cVar15,uVar56,uVar19,uVar20);
              }
            }
            ppcVar41 = (code **)0x48;
            ppcVar23 = (code **)FUN_14001cfd0((longlong)*local_78,0x48);
            puVar44 = local_68;
            if (ppcVar23 != (code **)0x0) {
              *ppcVar23 = (code *)0x0;
              ppcVar23[1] = (code *)0x0;
              ppcVar23[6] = (code *)0x0;
              ppcVar23[7] = (code *)0x0;
              ppcVar23[4] = (code *)0x0;
              ppcVar23[5] = (code *)0x0;
              ppcVar23[2] = (code *)0x0;
              ppcVar23[3] = (code *)0x0;
              ppcVar23[8] = (code *)0x0;
              *(undefined1 *)ppcVar23 = 0x35;
              *(undefined2 *)((longlong)ppcVar23 + 0x32) = 0xffff;
              FUN_1400bf660((longlong)ppcVar23);
              pcVar35 = (code *)(ulonglong)*(uint *)(*local_78 + 0x94);
              if ((int)*(uint *)(*local_78 + 0x94) < (int)*(uint *)(ppcVar23 + 5)) {
                FUN_1400117e0((longlong *)local_78);
              }
              ppcVar23[2] = *(code **)(*ppcVar58 + 0x10);
              pcVar34 = (code *)FUN_14001cfd0((longlong)puVar45,0x49);
              if (pcVar34 == (code *)0x0) {
                ppcVar23[3] = (code *)0x0;
              }
              else {
                *(undefined8 *)pcVar34 = 0;
                *(undefined8 *)(pcVar34 + 8) = 0;
                *(undefined8 *)(pcVar34 + 0x30) = 0;
                *(undefined8 *)(pcVar34 + 0x38) = 0;
                *(undefined8 *)(pcVar34 + 0x20) = 0;
                *(undefined8 *)(pcVar34 + 0x28) = 0;
                *(undefined8 *)(pcVar34 + 0x10) = 0;
                *(undefined8 *)(pcVar34 + 0x18) = 0;
                *(undefined8 *)(pcVar34 + 0x40) = 0;
                *pcVar34 = (code)0xaf;
                *(undefined2 *)(pcVar34 + 0x32) = 0xffff;
                *(code **)(pcVar34 + 8) = pcVar34 + 0x48;
                pcVar34[0x48] = (code)0x0;
                *(undefined4 *)(pcVar34 + 0x28) = 1;
                ppcVar23[3] = pcVar34;
                *(int *)(pcVar34 + 0x2c) = (int)puVar4 + (int)uVar59;
                pcVar35 = (code *)(ulonglong)(uint)param_5[6];
                FUN_14007a650((ulonglong *)local_78,(byte *)ppcVar23,(ulonglong)pcVar35,0x10);
              }
              ppcVar23[2] = (code *)0x0;
              FUN_14004fd70((longlong)puVar45,(char *)ppcVar23);
              ppcVar41 = ppcVar23;
              puVar44 = local_68;
            }
          }
        }
LAB_14009e4fd:
        bVar63 = 1 < uVar59;
        uVar59 = uVar59 - 1;
      } while (bVar63);
      pcVar34 = local_70;
    }
  }
  ppcVar39 = (code **)0x0;
  goto LAB_14009e7ed;
  while (bVar5 = 2 < (longlong)ppcVar41, ppcVar41 = (code **)((longlong)ppcVar41 + -1), bVar5) {
LAB_1400a004d:
    pbVar48 = pbVar48 + -1;
    if ('A' < (char)*pbVar48) {
      uVar19 = SUB84(ppcVar41,0);
      break;
    }
  }
LAB_1400a08cb:
  ppcVar41 = (code **)0x5e;
  FUN_140073cc0((longlong *)local_78[2],0x5e,(int)uVar59,uVar19,0,(longlong *)ppcVar58,uVar19);
LAB_1400a08ee:
  iVar55 = (int)ppcVar39;
  local_108 = plVar47;
  if ((*(ushort *)((longlong)local_88 + 0x2e) == 0) ||
     (uVar18 != *(ushort *)((longlong)local_88 + 0x2e))) {
    if ((int)local_f8 != 0) {
      FUN_1400534d0((longlong)local_60,0x46,1,(int)local_f8);
    }
    uVar32 = (uint)bVar63 * 4 + uVar56 * 2 + (uint)local_c0;
    uVar31 = (&DAT_140105d28)[uVar32];
    local_98 = (code **)((ulonglong)local_98 & 0xffffffff00000000);
    uVar19 = (undefined4)local_d0;
    if ((uVar32 == 6) && (((ulonglong)local_88[5] & 0x100000) != 0)) {
      uVar20 = FUN_140073be0((longlong)local_60,0x7a,(*(short *)local_e8[2] + 9) / 10);
      local_98 = (code **)CONCAT44(local_98._4_4_,uVar20);
    }
    ppcVar39 = local_60;
    uVar32 = local_7c;
    uVar20 = (int)local_b8;
    FUN_140011af0((longlong *)local_60,uVar31,local_7c,(int)local_b8,uVar19,uVar18);
    if ((int)local_f8 != 0) {
      FUN_1400534d0((longlong)ppcVar39,0xb,0,*(uint *)(ppcVar39 + 0x13) + 2);
      FUN_140011af0((longlong *)ppcVar39,
                    (&DAT_140105d2a)[(int)local_c0 + (uint)(1 < (int)uVar18) * 4],uVar32,uVar20,
                    uVar19,uVar18 - uVar56);
    }
    puVar45 = local_a8;
    if (local_f0 != (code **)0x0) {
      ppcVar39 = *(code ***)(*local_f0 + 0x18);
      iVar51 = (int)local_d0;
      if ((int)local_98 == 0) {
        local_98 = (code **)((ulonglong)local_98 & 0xffffffff00000000);
      }
      else {
        param_5[0xf] = *(uint *)(local_60 + 0x13);
      }
      goto LAB_1400a0b71;
    }
    ppcVar41 = local_78;
    pcVar34 = local_70;
LAB_1400a0b06:
    ppcVar58 = local_a0;
    uVar56 = local_c8;
    iVar51 = (int)local_d0;
    if ((char)local_c4 == '\0') {
      if ((int)local_f8 == 0) {
        local_108 = (longlong *)0x0;
        ppcVar41 = (code **)0x49;
        FUN_1400534d0((longlong)local_60,0x49,0,iVar51 + iVar55);
      }
      iVar57 = iVar55 + 1;
    }
    else {
      iVar57 = iVar55;
    }
  }
  else {
    if (local_f0 == (code **)0x0) {
      local_98 = (code **)((ulonglong)local_98._4_4_ << 0x20);
      goto LAB_1400a0b06;
    }
    ppcVar39 = *(code ***)(*local_f0 + 0x18);
    local_98 = (code **)((ulonglong)local_98._4_4_ << 0x20);
    iVar51 = (int)local_d0;
LAB_1400a0b71:
    ppcVar58 = local_a0;
    ppcVar23 = local_f0;
    uVar59 = (ulonglong)(ushort)local_8c;
    uVar32 = iVar51 + (int)local_d8;
    uVar56 = local_8c & 0xffff;
    uVar18 = local_8c & 0xffff;
    ppcVar41 = ppcVar39;
    FUN_1400a9e30((ulonglong *)local_78,(byte *)ppcVar39,uVar32,uVar18);
    uVar17 = *(ushort *)((longlong)ppcVar23 + 0x12);
    if ((uVar17 & 0x100) != 0) {
      if ((*local_60)[99] == (code)0x0) {
        pcVar35 = local_60[0x12] + (longlong)(int)*(uint *)(local_60 + 0x13) * 0x18 + -0x18;
      }
      else {
        pcVar35 = (code *)&DAT_14011eb68;
      }
      uVar43 = param_5[0xb];
      *(uint *)(pcVar35 + 0xc) = uVar43 >> 1;
      uVar43 = uVar43 & 1;
      ppcVar41 = (code **)(ulonglong)uVar43;
      *(short *)(pcVar35 + 2) = (short)uVar43;
    }
    if ((-1 < (char)uVar17) &&
       (bVar63 = FUN_14007eb90((byte *)ppcVar39), (int)CONCAT71(extraout_var_00,bVar63) != 0)) {
      ppcVar41 = (code **)0x32;
      uVar59 = local_b8 & 0xffffffff;
      FUN_1400534d0((longlong)local_60,0x32,uVar32,(int)local_b8);
    }
    ppcVar23 = local_100;
    if (local_100 != (code **)0x0) {
      FUN_1400aa150((byte *)ppcVar39,uVar56,(uint *)local_100,uVar59);
      ppcVar41 = (code **)(ulonglong)uVar32;
      FUN_1400aa330((longlong)local_78,uVar32,uVar18,(longlong *)ppcVar23);
    }
    pcVar34 = local_70;
    uVar56 = local_c8;
    cVar16 = *(char *)ppcVar39;
    if (cVar16 == -0x51) {
      cVar16 = *(char *)((longlong)ppcVar39 + 2);
    }
    iVar57 = uVar18 + (int)local_d8;
    if (cVar16 == -0x50) {
LAB_1400a0c96:
      if (*(int *)ppcVar39[4] < 2) goto LAB_1400a0ca0;
      local_108 = (longlong *)0x1;
    }
    else {
      if (cVar16 == -0x77) {
        ppcVar39 = (code **)ppcVar39[4];
        goto LAB_1400a0c96;
      }
LAB_1400a0ca0:
      ppcVar41 = local_f0;
      FUN_1400aa080(param_5,(longlong *)local_f0);
    }
    iVar55 = (int)local_d8;
  }
  if (ppcVar58 != (code **)0x0) {
    if (puVar45 == (undefined *)0x0) {
LAB_1400a0d22:
      if (DAT_14011ca28 != 0) {
        iVar21 = (*DAT_14011ca60)(ppcVar58);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar21;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(ppcVar58);
    }
    else if (*(longlong *)(puVar45 + 0x300) == 0) {
      if (*(code ***)(puVar45 + 0x1f0) <= ppcVar58) goto LAB_1400a0d22;
      if (ppcVar58 < *(code ***)(puVar45 + 0x1e0)) {
        if (ppcVar58 < *(code ***)(puVar45 + 0x1e8)) goto LAB_1400a0d22;
        *ppcVar58 = *(code **)(puVar45 + 0x1c8);
        *(code ***)(puVar45 + 0x1c8) = ppcVar58;
      }
      else {
        *ppcVar58 = *(code **)(puVar45 + 0x1d8);
        *(code ***)(puVar45 + 0x1d8) = ppcVar58;
      }
    }
    else {
      FUN_14001cf80((longlong)puVar45,(ulonglong)ppcVar58);
      ppcVar41 = ppcVar58;
    }
  }
  ppcVar39 = local_100;
  if (local_100 != (code **)0x0) {
    if (puVar45 == (undefined *)0x0) {
LAB_1400a0db6:
      if (DAT_14011ca28 != 0) {
        iVar21 = (*DAT_14011ca60)(local_100);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar21;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(ppcVar39);
    }
    else if (*(longlong *)(puVar45 + 0x300) == 0) {
      if (*(code ***)(puVar45 + 0x1f0) <= local_100) goto LAB_1400a0db6;
      if (local_100 < *(code ***)(puVar45 + 0x1e0)) {
        if (local_100 < *(code ***)(puVar45 + 0x1e8)) goto LAB_1400a0db6;
        *local_100 = *(code **)(puVar45 + 0x1c8);
        *(code ***)(puVar45 + 0x1c8) = local_100;
      }
      else {
        *local_100 = *(code **)(puVar45 + 0x1d8);
        *(code ***)(puVar45 + 0x1d8) = local_100;
      }
    }
    else {
      ppcVar41 = local_100;
      FUN_14001cf80((longlong)puVar45,(ulonglong)local_100);
    }
  }
  ppcVar39 = local_60;
  if (param_5[0xf] == 0) {
    param_5[0xf] = *(uint *)(local_60 + 0x13);
  }
  uVar19 = (int)local_b8;
  if (iVar57 != 0) {
    if ((int)local_f8 != 0) {
      FUN_1400534d0((longlong)local_60,0x14,(int)local_f8,*(uint *)(local_60 + 0x13) + 3);
    }
    ppcVar41 = (code **)(ulonglong)
                        (byte)"*(\')MULTI-INDEX OR"[(uint)((int)local_108 + (int)local_c0 * 2)];
    FUN_140011af0((longlong *)ppcVar39,
                  "*(\')MULTI-INDEX OR"[(uint)((int)local_108 + (int)local_c0 * 2)],local_7c,uVar19,
                  iVar51,iVar57);
    if ((int)local_98 != 0) {
      if ((*local_60)[99] == (code)0x0) {
        iVar21 = *(uint *)(local_60 + 0x13) - 1;
        if (-1 < (int)local_98) {
          iVar21 = (int)local_98;
        }
        pcVar35 = local_60[0x12] + (longlong)iVar21 * 0x18;
      }
      else {
        pcVar35 = (code *)&DAT_14011eb68;
      }
      *(uint *)(pcVar35 + 8) = *(uint *)(local_60 + 0x13);
      ppcVar41 = local_60;
    }
  }
  ppcVar39 = local_60;
  pcVar35 = local_f8;
  if ((int)local_f8 != 0) {
    FUN_1400534d0((longlong)local_60,0x12,(int)local_f8,*(uint *)(local_60 + 0x13) + 2);
    ppcVar41 = (code **)(ulonglong)
                        (byte)"*(\')MULTI-INDEX OR"[(uint)((int)local_b0 + (int)local_c0 * 2)];
    pcVar35 = (code *)(ulonglong)local_7c;
    FUN_140011af0((longlong *)ppcVar39,
                  "*(\')MULTI-INDEX OR"[(uint)((int)local_b0 + (int)local_c0 * 2)],local_7c,uVar19,
                  iVar51,iVar57 + (int)local_b0);
  }
  uVar32 = local_7c;
  uVar18 = *(uint *)(local_88 + 5);
  if ((uVar18 & 0x40000) != 0) {
    ppcVar41 = (code **)0x7b;
    pcVar35 = (code *)(ulonglong)local_7c;
    FUN_140053550((longlong)local_60,0x7b,local_7c,iVar55,iVar55);
    uVar18 = *(uint *)(local_88 + 5);
  }
  ppcVar39 = local_e8;
  if (((uVar18 & 0x40) == 0) || (((byte)pcVar34[0x3c] & 0x20) != 0)) {
    if (((byte)local_e8[3][0x30] & 0x80) == 0) {
      pcVar35 = (code *)(ulonglong)uVar56;
      ppcVar41 = local_e8;
      FUN_1400aa3c0((longlong *)pcVar34,(longlong)local_e8,uVar56,uVar32);
    }
    else if (uVar56 != uVar32) {
      pcVar35 = local_e8[3] + 0x10;
      do {
        lVar38 = *(longlong *)pcVar35;
        pcVar35 = (code *)(lVar38 + 0x28);
      } while ((*(uint *)(lVar38 + 100) & 3) != 2);
      iVar55 = FUN_140078720((longlong)local_78,(uint)*(ushort *)(lVar38 + 0x5e));
      ppcVar39 = local_60;
      if (*(short *)(lVar38 + 0x5e) == 0) {
        uVar18 = 0;
      }
      else {
        uVar59 = 0;
        ppcVar41 = local_e8;
        do {
          iVar51 = -1;
          if ((ulonglong)*(ushort *)(ppcVar41 + 0xc) != 0) {
            uVar52 = 0;
            do {
              if (*(short *)(*(longlong *)(lVar38 + 8) + uVar59 * 2) ==
                  *(short *)(ppcVar41[1] + uVar52 * 2)) {
                iVar51 = (int)(short)uVar52;
                break;
              }
              uVar52 = uVar52 + 1;
            } while (*(ushort *)(ppcVar41 + 0xc) != uVar52);
          }
          iVar57 = (int)uVar59 + iVar55;
          uVar18 = *(uint *)(ppcVar39 + 0x13);
          lVar25 = (longlong)(int)uVar18;
          if ((int)uVar18 < (int)*(uint *)((longlong)ppcVar39 + 0x9c)) {
            *(uint *)(ppcVar39 + 0x13) = uVar18 + 1;
            pcVar35 = ppcVar39[0x12];
            *(undefined4 *)(pcVar35 + lVar25 * 0x18) = 0x5c;
            *(uint *)(pcVar35 + lVar25 * 0x18 + 4) = uVar32;
            *(int *)(pcVar35 + lVar25 * 0x18 + 8) = iVar51;
            *(int *)(pcVar35 + lVar25 * 0x18 + 0xc) = iVar57;
            *(undefined8 *)(pcVar35 + lVar25 * 0x18 + 0x10) = 0;
          }
          else {
            FUN_1400535b0((longlong)ppcVar39,0x5c,uVar32,iVar51,iVar57);
            ppcVar39 = local_60;
            ppcVar41 = local_e8;
          }
          uVar59 = uVar59 + 1;
          uVar18 = (uint)*(ushort *)(lVar38 + 0x5e);
        } while (uVar59 < *(ushort *)(lVar38 + 0x5e));
      }
      ppcVar41 = (code **)0x1e;
      pcVar35 = (code *)(ulonglong)uVar56;
      FUN_140011af0((longlong *)ppcVar39,0x1e,uVar56,(int)local_110,iVar55,uVar18);
      ppcVar39 = local_e8;
    }
  }
  else {
    ppcVar39 = (code **)0x0;
  }
  if (*param_5 == 0) {
    if (((byte)pcVar34[0x3c] & 0x20) == 0) {
      ppcVar41 = (code **)(ulonglong)uVar56;
      pcVar35 = (code *)(ulonglong)uVar32;
      FUN_1400aa950((longlong)local_e8,uVar56,uVar32,(undefined8 *)pcVar34);
    }
    if (local_e8[9] != (code *)0x0) {
      ppcVar41 = (code **)(ulonglong)uVar56;
      pcVar35 = local_128;
      FUN_1400aac10((byte *)local_e8[9],uVar56,(longlong)local_128);
    }
  }
  uVar56 = *(uint *)(local_88 + 5);
  if ((uVar56 & 0x1000) == 0) {
    if ((uint)local_c0 == 0) {
      *(undefined1 *)((longlong)param_5 + 0x35) = 5;
    }
    else {
      *(undefined1 *)((longlong)param_5 + 0x35) = 4;
    }
  }
  else {
    *(undefined1 *)((longlong)param_5 + 0x35) = 0xb3;
  }
  param_5[0xe] = uVar32;
  *(byte *)((longlong)param_5 + 0x36) = (byte)(uVar56 >> 0x10) & 1;
  puVar44 = local_68;
  if ((uVar56 & 0xf) == 0) {
    *(undefined1 *)((longlong)param_5 + 0x37) = 1;
  }
LAB_14009e7ed:
  bVar13 = (ppcVar39 == (code **)0x0) + 1;
  do {
    if (*(int *)(pcVar34 + 0x84) < 1) goto LAB_14009ebc1;
    puVar61 = *(undefined8 **)(pcVar34 + 0x90);
    iVar55 = *(int *)(pcVar34 + 0x84) + 1;
    bVar14 = 0;
    do {
      uVar17 = *(ushort *)((longlong)puVar61 + 0x12);
      if ((uVar17 & 6) == 0) {
        if ((puVar61[6] & *(ulonglong *)(param_5 + 0x16)) != 0) {
          pcVar34[0x44] = (code)((byte)pcVar34[0x44] | 2);
          goto LAB_14009e84a;
        }
        ppcVar58 = (code **)*puVar61;
        if (((*(byte *)((longlong)puVar44 + 0x3c) & 8) != 0) &&
           (((ulonglong)*ppcVar58 & 0x100000000) == 0)) goto LAB_14009e84a;
        if (bVar13 == 1) {
          local_1a0 = param_5[1];
          local_198 = (code *)0x0;
          local_188 = 0;
          uStack_180 = 0;
          local_178 = 0;
          uStack_177 = 0;
          uStack_175 = 0;
          sStack_174 = 0;
          uStack_172 = 0;
          pcStack_190 = FUN_1400a82d0;
          uStack_170 = &local_1a8;
          local_1a8 = ppcVar39;
          if (ppcVar58 == (code **)0x0) {
LAB_14009e8d2:
            uVar17 = *(ushort *)((longlong)puVar61 + 0x12);
            if ((uVar17 & 0x1000) != 0) {
              if (bVar14 == 0) {
                bVar14 = 3;
              }
              goto LAB_14009e84a;
            }
            goto LAB_14009e8e2;
          }
          ppcVar41 = ppcVar58;
          FUN_14007c080((longlong)&local_198,(longlong)ppcVar58);
          puVar44 = local_68;
          bVar12 = 2;
          if (sStack_174 == 0) goto LAB_14009e8d2;
        }
        else {
          if (bVar13 < 3) goto LAB_14009e8d2;
LAB_14009e8e2:
          if (((uVar17 & 0x200) == 0) || (uVar56 = param_5[0xb], uVar56 == 0)) {
            pcVar35 = local_110;
            FUN_14007a650((ulonglong *)local_78,(byte *)ppcVar58,(ulonglong)local_110,0x10);
          }
          else {
            cVar15 = (code)(((byte)uVar56 & 1) * '\x02' + '\x12');
            uVar18 = *(uint *)(local_60 + 0x13);
            if ((int)uVar18 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
              lVar38 = (longlong)(int)uVar18;
              *(uint *)(local_60 + 0x13) = uVar18 + 1;
              pcVar35 = local_60[0x12];
              pcVar35[lVar38 * 0x18] = cVar15;
              *(undefined2 *)(pcVar35 + lVar38 * 0x18 + 2) = 0;
              *(uint *)(pcVar35 + lVar38 * 0x18 + 4) = uVar56 >> 1;
              pcVar35[lVar38 * 0x18 + 1] = (code)0x0;
              *(undefined8 *)(pcVar35 + lVar38 * 0x18 + 8) = 0;
              *(undefined8 *)(pcVar35 + lVar38 * 0x18 + 8 + 8) = 0;
            }
            else {
              uVar18 = FUN_1400535b0((longlong)local_60,cVar15,uVar56 >> 1,0,0);
            }
            pcVar35 = local_110;
            FUN_14007a650((ulonglong *)local_78,(byte *)ppcVar58,(ulonglong)local_110,0x10);
            if (uVar18 != 0) {
              pcVar34 = (code *)&DAT_14011eb68;
              if ((*local_60)[99] == (code)0x0) {
                uVar56 = *(uint *)(local_60 + 0x13) - 1;
                if (-1 < (int)uVar18) {
                  uVar56 = uVar18;
                }
                pcVar34 = local_60[0x12] + (longlong)(int)uVar56 * 0x18;
                ppcVar58 = local_60;
              }
              *(uint *)(pcVar34 + 8) = *(uint *)(local_60 + 0x13);
            }
          }
          *(byte *)((longlong)puVar61 + 0x12) = *(byte *)((longlong)puVar61 + 0x12) | 4;
          ppcVar41 = ppcVar58;
          puVar44 = local_68;
          pcVar34 = local_70;
          bVar12 = bVar14;
        }
      }
      else {
LAB_14009e84a:
        bVar12 = bVar14;
      }
      puVar61 = puVar61 + 7;
      iVar55 = iVar55 + -1;
      bVar14 = bVar12;
    } while (1 < iVar55);
    bVar13 = bVar12;
  } while (bVar12 != 0);
  if (0 < *(int *)(pcVar34 + 0x84)) {
    plVar47 = *(longlong **)(pcVar34 + 0x90);
    iVar55 = *(int *)(pcVar34 + 0x84);
    do {
      pppcVar11 = uStack_170;
      if ((*(byte *)((longlong)plVar47 + 0x12) & 6) == 0) {
        if (((((*(ushort *)((longlong)plVar47 + 0x14) & 0x82) != 0) &&
             ((*(ushort *)((longlong)plVar47 + 0x14) & 0x800) != 0)) &&
            (*(uint *)((longlong)plVar47 + 0x1c) == local_c8)) &&
           ((*(byte *)((longlong)puVar44 + 0x3c) & 8) == 0)) {
          lVar38 = *plVar47;
          local_198 = local_128;
          pcStack_190 = local_128;
          local_188 = 0;
          uStack_180 = 0;
          local_178 = 0;
          sStack_174 = 0x83;
          uStack_172 = 0;
          uStack_170._0_4_ = 0;
          uStack_170._4_4_ = local_c8;
          uStack_177 = 0x101;
          pppcVar11 = (code ***)((ulonglong)local_c8 << 0x20);
          if ((int)plVar47[4] != -2) {
            local_140 = (undefined2)plVar47[4];
            plVar24 = FUN_1400a44d0(&local_198,ppcVar41,(byte *)pcVar35,(ulonglong)puVar44);
            puVar44 = local_68;
            pppcVar11 = (code ***)CONCAT44(uStack_170._4_4_,(undefined4)uStack_170);
            if (plVar24 != (longlong *)0x0) {
              plVar62 = (longlong *)0x0;
              do {
                if ((param_6 & plVar24[5]) == 0) {
                  if ((plVar24[5] == 0) && ((*(byte *)((longlong)plVar24 + 0x14) & 0x82) != 0)) {
                    plVar62 = plVar24;
                    goto LAB_14009eb88;
                  }
                  if (plVar62 == (longlong *)0x0) {
                    plVar62 = plVar24;
                  }
                }
                plVar24 = FUN_1400a44d0(&local_198,ppcVar41,(byte *)pcVar35,(ulonglong)local_68);
              } while (plVar24 != (longlong *)0x0);
              puVar44 = local_68;
              pppcVar11 = (code ***)CONCAT44(uStack_170._4_4_,(undefined4)uStack_170);
              if (plVar62 != (longlong *)0x0) {
LAB_14009eb88:
                puVar44 = local_68;
                pppcVar11 = (code ***)CONCAT44(uStack_170._4_4_,(undefined4)uStack_170);
                if (((*(byte *)((longlong)plVar62 + 0x12) & 4) == 0) &&
                   (((puVar61 = (undefined8 *)*plVar62,
                     (*(byte *)((longlong)plVar62 + 0x14) & 1) == 0 ||
                     ((*(byte *)((longlong)puVar61 + 5) & 8) == 0)) ||
                    (pppcVar11 = (code ***)CONCAT44(uStack_170._4_4_,(undefined4)uStack_170),
                    **(int **)(puVar61[4] + 0x20) < 2)))) {
                  local_158 = puVar61[8];
                  local_198 = (code *)*puVar61;
                  pcStack_190 = (code *)puVar61[1];
                  uStack_180 = puVar61[3];
                  uVar6 = puVar61[4];
                  local_168 = puVar61[6];
                  uStack_160 = puVar61[7];
                  local_178 = (undefined1)uVar6;
                  uStack_177 = (undefined2)((ulonglong)uVar6 >> 8);
                  uStack_175 = (undefined1)((ulonglong)uVar6 >> 0x18);
                  sStack_174 = (short)((ulonglong)uVar6 >> 0x20);
                  uStack_172 = (undefined2)((ulonglong)uVar6 >> 0x30);
                  uStack_170._0_4_ = (undefined4)puVar61[5];
                  uStack_170._4_4_ = (uint)((ulonglong)puVar61[5] >> 0x20);
                  local_188 = *(undefined8 *)(lVar38 + 0x10);
                  ppcVar41 = &local_198;
                  pcVar35 = local_110;
                  FUN_14007a650((ulonglong *)local_78,(byte *)&local_198,(ulonglong)local_110,0x10);
                  *(byte *)((longlong)plVar62 + 0x12) = *(byte *)((longlong)plVar62 + 0x12) | 4;
                  puVar44 = local_68;
                  pppcVar11 = (code ***)CONCAT44(uStack_170._4_4_,(undefined4)uStack_170);
                }
              }
            }
          }
        }
      }
      uStack_170 = pppcVar11;
      plVar47 = plVar47 + 7;
      iVar51 = iVar55 + -1;
      bVar63 = 0 < iVar55;
      pcVar34 = local_70;
      iVar55 = iVar51;
    } while (iVar51 != 0 && bVar63);
  }
LAB_14009ebc1:
  ppcVar39 = local_78;
  iVar55 = *param_5;
  if (iVar55 != 0) {
    uVar56 = *(uint *)(local_60 + 0x13);
    lVar38 = (longlong)(int)uVar56;
    param_5[7] = uVar56;
    if ((int)uVar56 < (int)*(uint *)((longlong)local_60 + 0x9c)) {
      *(uint *)(local_60 + 0x13) = uVar56 + 1;
      pcVar35 = local_60[0x12];
      *(undefined8 *)(pcVar35 + lVar38 * 0x18) = 0x100000046;
      *(int *)(pcVar35 + lVar38 * 0x18 + 8) = iVar55;
      *(undefined4 *)(pcVar35 + lVar38 * 0x18 + 0xc) = 0;
      *(undefined8 *)(pcVar35 + lVar38 * 0x18 + 0x10) = 0;
    }
    else {
      FUN_1400535b0((longlong)local_60,0x46,1,iVar55,0);
    }
    iVar55 = *(int *)(pcVar34 + 0x84);
    if (0 < iVar55) {
      puVar44 = *(undefined8 **)(pcVar34 + 0x90);
      iVar51 = 0;
      do {
        if (((*(byte *)((longlong)puVar44 + 0x12) & 6) == 0) &&
           ((puVar44[6] & *(ulonglong *)(param_5 + 0x16)) == 0)) {
          FUN_14007a650((ulonglong *)ppcVar39,(byte *)*puVar44,(ulonglong)local_110,0x10);
          *(byte *)((longlong)puVar44 + 0x12) = *(byte *)((longlong)puVar44 + 0x12) | 4;
          iVar55 = *(int *)(pcVar34 + 0x84);
        }
        iVar51 = iVar51 + 1;
        puVar44 = puVar44 + 7;
      } while (iVar51 < iVar55);
    }
  }
  return *(ulonglong *)(param_5 + 0x16);
}


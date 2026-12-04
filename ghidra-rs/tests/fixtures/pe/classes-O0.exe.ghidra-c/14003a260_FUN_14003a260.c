
longlong FUN_14003a260(longlong *param_1,undefined8 param_2,ulonglong param_3,ulonglong param_4)

{
  byte bVar1;
  undefined1 uVar2;
  longlong lVar3;
  ulonglong *puVar4;
  char cVar5;
  char *pcVar6;
  byte *pbVar7;
  undefined8 uVar8;
  undefined1 **ppuVar9;
  undefined1 **ppuVar10;
  longlong *plVar11;
  undefined8 *puVar12;
  byte *pbVar13;
  char *pcVar14;
  longlong lVar15;
  longlong lVar16;
  ulonglong uVar17;
  undefined1 ***_Memory;
  undefined1 ***_Size;
  longlong *plVar18;
  uint uVar19;
  uint *puVar20;
  ulonglong uVar21;
  undefined8 *puVar22;
  bool bVar23;
  bool bVar24;
  bool bVar25;
  longlong local_138 [19];
  undefined1 **local_a0;
  longlong local_98;
  longlong local_90;
  undefined1 **local_88;
  longlong local_80;
  undefined1 **local_78;
  undefined8 uStack_70;
  undefined8 local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  ulonglong local_50;
  char local_48;
  
  FUN_14003c570(local_138,(longlong)param_1);
  pbVar7 = (byte *)*param_1;
  uVar17 = param_1[1] - (longlong)pbVar7;
  if (uVar17 == 0) {
LAB_14003a30a:
    local_60 = (undefined1 **)(((ulonglong)local_60 >> 0x10 & 0xffff) << 0x10);
    local_58 = 0;
    local_50 = param_1[0x5b] - param_1[0x5a] >> 3;
    local_48 = '\0';
    local_a0 = FUN_14003c760(param_1,(undefined1 *)&local_60,param_3,(undefined1 **)param_4);
    if (local_a0 == (undefined1 **)0x0) goto LAB_14003ab98;
    lVar15 = param_1[0x5a];
    uVar17 = param_1[0x5b] - lVar15 >> 3;
    if (local_50 < uVar17) {
      if (((longlong *)param_1[0x53] == (longlong *)param_1[0x54]) ||
         (plVar18 = *(longlong **)param_1[0x53], plVar18 == (longlong *)0x0)) goto LAB_14003ab98;
      lVar3 = *plVar18;
      param_4 = plVar18[1] - lVar3 >> 3;
      uVar21 = local_50;
      do {
        lVar16 = *(longlong *)(lVar15 + uVar21 * 8);
        ppuVar10 = *(undefined1 ***)(lVar16 + 0x10);
        if (param_4 <= ppuVar10) goto LAB_14003ab98;
        *(undefined8 *)(lVar16 + 0x18) = *(undefined8 *)(lVar3 + (longlong)ppuVar10 * 8);
        uVar21 = uVar21 + 1;
      } while (uVar17 != uVar21);
    }
    param_1[0x5b] = lVar15 + local_50 * 8;
    puVar4 = (ulonglong *)*param_1;
    pbVar7 = (byte *)param_1[1];
    _Memory = (undefined1 ***)(pbVar7 + -(longlong)puVar4);
    ppuVar9 = local_a0;
    if ((_Memory == (undefined1 ***)0x0) ||
       ((uVar19 = (byte)*puVar4 - 0x2e, param_3 = (ulonglong)uVar19, uVar19 < 0x32 &&
        (param_4 = 0x2000000800001, (0x2000000800001U >> (param_3 & 0x3f) & 1) != 0))))
    goto LAB_14003ab9a;
    local_90 = 0;
    if ((undefined1 ***)0xc < _Memory) {
      _Memory = (undefined1 ***)(*puVar4 ^ 0x6c62616e65396155);
      param_3 = *(ulonglong *)((longlong)puVar4 + 5) ^ 0x4966695f656c6261 | (ulonglong)_Memory;
      if (param_3 == 0) {
        pbVar13 = (byte *)((longlong)puVar4 + 0xd);
        *param_1 = (longlong)pbVar13;
        param_3 = param_1[3] - param_1[2] >> 3;
        ppuVar9 = (undefined1 **)0x0;
        while( true ) {
          if ((pbVar13 != pbVar7) && (*pbVar13 == 0x45)) {
            *param_1 = (longlong)(pbVar13 + 1);
            _Memory = &local_78;
            FUN_14003d370(_Memory,(longlong)param_1,param_3,param_4);
            local_90 = FUN_14003d2c0((longlong)param_1,_Memory,param_3,param_4);
            goto LAB_14003a454;
          }
          pcVar14 = FUN_14003ceb0(param_1);
          if (pcVar14 == (char *)0x0) break;
          puVar22 = (undefined8 *)param_1[3];
          if (puVar22 == (undefined8 *)param_1[4]) {
            plVar18 = (longlong *)param_1[2];
            uVar17 = (longlong)puVar22 - (longlong)plVar18;
            if (plVar18 == param_1 + 5) {
              puVar12 = malloc(uVar17 * 2);
              if (puVar12 == (undefined8 *)0x0) goto LAB_14003aca4;
              FUN_140012980(puVar12,plVar18,uVar17);
              param_1[2] = (longlong)puVar12;
            }
            else {
              puVar12 = realloc(plVar18,uVar17 * 2);
              param_1[2] = (longlong)puVar12;
              if (puVar12 == (undefined8 *)0x0) goto LAB_14003aca4;
            }
            puVar22 = (undefined8 *)((longlong)puVar12 + uVar17);
            param_1[4] = (longlong)(puVar12 + ((longlong)uVar17 >> 2));
          }
          param_1[3] = (longlong)(puVar22 + 1);
          *puVar22 = pcVar14;
          pbVar13 = (byte *)*param_1;
          pbVar7 = (byte *)param_1[1];
        }
        goto LAB_14003ab9a;
      }
    }
LAB_14003a454:
    local_88 = (undefined1 **)0x0;
    if ((((char)local_60 == '\0') && (local_60._1_1_ != '\0')) &&
       (local_88 = FUN_14003ae30(param_1,_Memory,param_3,(undefined1 **)param_4),
       local_88 == (undefined1 **)0x0)) goto LAB_14003ab98;
    cVar5 = local_48;
    local_78 = (undefined1 **)0x0;
    uStack_70 = 0;
    pcVar6 = (char *)*param_1;
    pcVar14 = (char *)param_1[1];
    if ((pcVar6 == pcVar14) || (*pcVar6 != 'v')) {
      lVar15 = param_1[3];
      lVar3 = param_1[2];
      local_98 = lVar15 - lVar3 >> 3;
      ppuVar9 = (undefined1 **)0x0;
      do {
        ppuVar10 = FUN_14003ae30(param_1,_Memory,param_3,(undefined1 **)param_4);
        if (ppuVar10 == (undefined1 **)0x0) goto LAB_14003ab9a;
        puVar22 = (undefined8 *)param_1[3];
        if ((lVar15 - lVar3 == (longlong)puVar22 - param_1[2]) && (cVar5 != '\0')) {
          plVar18 = (longlong *)param_1[0x266];
          lVar16 = plVar18[1];
          plVar11 = plVar18;
          if (lVar16 - 0xfd0U < 0xfffffffffffff010) {
            uVar8 = 0x1000;
            plVar11 = malloc(0x1000);
            if (plVar11 == (longlong *)0x0) goto LAB_14003aca9;
            *plVar11 = (longlong)plVar18;
            plVar11[1] = 0;
            param_1[0x266] = (longlong)plVar11;
            lVar16 = 0;
          }
          plVar11[1] = lVar16 + 0x20;
          *(undefined2 *)((longlong)plVar11 + lVar16 + 0x18) = 0x4057;
          *(byte *)((longlong)plVar11 + lVar16 + 0x1a) =
               *(byte *)((longlong)plVar11 + lVar16 + 0x1a) & 0xf0 | 5;
          *(undefined ***)((longlong)plVar11 + lVar16 + 0x10) = &PTR_FUN_140067478;
          *(undefined1 ***)((longlong)plVar11 + lVar16 + 0x20) = ppuVar10;
          ppuVar10 = (undefined1 **)((longlong)plVar11 + lVar16 + 0x10);
          puVar22 = (undefined8 *)param_1[3];
        }
        if (puVar22 == (undefined8 *)param_1[4]) {
          _Memory = (undefined1 ***)param_1[2];
          uVar17 = (longlong)puVar22 - (longlong)_Memory;
          _Size = (undefined1 ***)(uVar17 * 2);
          if (_Memory == (undefined1 ***)(param_1 + 5)) {
            puVar12 = malloc((size_t)_Size);
            if (puVar12 == (undefined8 *)0x0) {
LAB_14003aca4:
                    /* WARNING: Subroutine does not return */
              abort();
            }
            param_3 = uVar17;
            FUN_140012980(puVar12,_Memory,uVar17);
            param_1[2] = (longlong)puVar12;
          }
          else {
            puVar12 = realloc(_Memory,(size_t)_Size);
            param_1[2] = (longlong)puVar12;
            _Memory = _Size;
            if (puVar12 == (undefined8 *)0x0) goto LAB_14003aca4;
          }
          puVar22 = (undefined8 *)((longlong)puVar12 + uVar17);
          param_1[4] = (longlong)(puVar12 + ((longlong)uVar17 >> 2));
        }
        param_1[3] = (longlong)(puVar22 + 1);
        *puVar22 = ppuVar10;
      } while (((byte *)param_1[1] != (byte *)*param_1) &&
              ((uVar19 = *(byte *)*param_1 - 0x2e, 0x31 < uVar19 ||
               ((0x2000800800001U >> ((ulonglong)uVar19 & 0x3f) & 1) == 0))));
      FUN_14003d370(&local_78,(longlong)param_1,local_98,param_4);
      pcVar6 = (char *)*param_1;
      pcVar14 = (char *)param_1[1];
    }
    else {
      pcVar6 = pcVar6 + 1;
      *param_1 = (longlong)pcVar6;
    }
    local_80 = 0;
    if ((pcVar6 != pcVar14) && (*pcVar6 == 'Q')) {
      *param_1 = (longlong)(pcVar6 + 1);
      uVar2 = *(undefined1 *)((longlong)param_1 + 0x30a);
      *(undefined1 *)((longlong)param_1 + 0x30a) = 1;
      local_80 = FUN_1400402c0(param_1);
      *(undefined1 *)((longlong)param_1 + 0x30a) = uVar2;
      if (local_80 == 0) goto LAB_14003ab98;
    }
    ppuVar9 = (undefined1 **)
              FUN_14003d480((longlong)param_1,&local_88,&local_a0,&local_78,&local_90,&local_80,
                            (undefined4 *)((longlong)&local_60 + 4),&local_58);
LAB_14003ab4f:
  }
  else {
    bVar1 = *pbVar7;
    param_3 = (ulonglong)bVar1;
    if (bVar1 == 0x47) {
      if (1 < uVar17) {
        bVar1 = pbVar7[1];
        if (bVar1 == 0x49) {
          *param_1 = (longlong)(pbVar7 + 2);
          local_60 = (undefined1 **)0x0;
          _Memory = (undefined1 ***)&local_60;
          uVar8 = FUN_14003e140(param_1,(longlong *)_Memory,0x47,param_4);
          ppuVar10 = local_60;
          if (local_60 != (undefined1 **)0x0 && (char)uVar8 == '\0') {
            plVar18 = (longlong *)param_1[0x266];
            lVar15 = plVar18[1];
            plVar11 = plVar18;
            if (lVar15 - 0xfc0U < 0xfffffffffffff010) {
              uVar8 = 0x1000;
              plVar11 = malloc(0x1000);
              if (plVar11 == (longlong *)0x0) {
LAB_14003aca9:
                    /* WARNING: Subroutine does not return */
                FUN_140005b00(uVar8,_Memory,param_3,param_4);
              }
              *plVar11 = (longlong)plVar18;
              plVar11[1] = 0;
              param_1[0x266] = (longlong)plVar11;
              lVar15 = 0;
            }
            plVar11[1] = lVar15 + 0x30;
            ppuVar9 = (undefined1 **)((longlong)plVar11 + lVar15 + 0x10);
            *(undefined2 *)((longlong)plVar11 + lVar15 + 0x18) = 0x4015;
            *(byte *)((longlong)plVar11 + lVar15 + 0x1a) =
                 *(byte *)((longlong)plVar11 + lVar15 + 0x1a) & 0xf0 | 5;
            *(undefined ***)((longlong)plVar11 + lVar15 + 0x10) = &PTR_FUN_140063c70;
            *(char **)((longlong)plVar11 + lVar15 + 0x20) = "initializer for module ";
            *(undefined8 *)((longlong)plVar11 + lVar15 + 0x28) = 0x17;
            *(undefined1 ***)((longlong)plVar11 + lVar15 + 0x30) = ppuVar10;
            goto LAB_14003ab9a;
          }
        }
        else if (bVar1 == 0x52) {
          *param_1 = (longlong)(pbVar7 + 2);
          local_60 = FUN_14003c760(param_1,(undefined1 *)0x0,0x47,(undefined1 **)param_4);
          if (local_60 != (undefined1 **)0x0) {
            pbVar7 = (byte *)*param_1;
            pbVar13 = (byte *)param_1[1];
            bVar25 = true;
            if (pbVar13 != pbVar7) {
              bVar1 = *pbVar7;
              param_3 = (ulonglong)bVar1;
              if ('/' < (char)bVar1) {
                bVar23 = bVar1 < 0x3a;
                param_4 = CONCAT71((int7)(param_4 >> 8),bVar23);
                bVar24 = (byte)(bVar1 + 0xbf) < 0x1a;
                param_3 = (ulonglong)(bVar24 || bVar23);
                if (bVar24 || bVar23) {
                  do {
                    bVar1 = *pbVar7;
                    if (((char)bVar1 < '0') ||
                       (param_3 = (ulonglong)(bVar1 < 0x3a),
                       0x19 < (byte)(bVar1 + 0xbf) && bVar1 >= 0x3a)) break;
                    pbVar7 = pbVar7 + 1;
                    *param_1 = (longlong)pbVar7;
                  } while (pbVar7 != pbVar13);
                  bVar25 = false;
                }
              }
            }
            if ((pbVar7 == pbVar13) || (*pbVar7 != 0x5f)) {
              if (!bVar25) goto LAB_14003ab98;
            }
            else {
              *param_1 = (longlong)(pbVar7 + 1);
            }
            ppuVar9 = (undefined1 **)FUN_14003e080((longlong)param_1,&local_60,param_3,param_4);
            goto LAB_14003ab4f;
          }
        }
        else if (bVar1 == 0x56) {
          *param_1 = (longlong)(pbVar7 + 2);
          ppuVar10 = FUN_14003c760(param_1,(undefined1 *)0x0,0x47,(undefined1 **)param_4);
          if (ppuVar10 != (undefined1 **)0x0) {
            plVar18 = (longlong *)param_1[0x266];
            lVar15 = plVar18[1];
            _Memory = (undefined1 ***)(lVar15 - 0xfc0);
            plVar11 = plVar18;
            if (_Memory < (undefined1 ***)0xfffffffffffff010) {
              uVar8 = 0x1000;
              plVar11 = malloc(0x1000);
              if (plVar11 == (longlong *)0x0) goto LAB_14003aca9;
              *plVar11 = (longlong)plVar18;
              plVar11[1] = 0;
              param_1[0x266] = (longlong)plVar11;
              lVar15 = 0;
            }
            plVar11[1] = lVar15 + 0x30;
            ppuVar9 = (undefined1 **)((longlong)plVar11 + lVar15 + 0x10);
            *(undefined2 *)((longlong)plVar11 + lVar15 + 0x18) = 0x4015;
            *(byte *)((longlong)plVar11 + lVar15 + 0x1a) =
                 *(byte *)((longlong)plVar11 + lVar15 + 0x1a) & 0xf0 | 5;
            *(undefined ***)((longlong)plVar11 + lVar15 + 0x10) = &PTR_FUN_140063c70;
            *(char **)((longlong)plVar11 + lVar15 + 0x20) = "guard variable for ";
            *(undefined8 *)((longlong)plVar11 + lVar15 + 0x28) = 0x13;
            *(undefined1 ***)((longlong)plVar11 + lVar15 + 0x30) = ppuVar10;
            goto LAB_14003ab9a;
          }
        }
      }
      goto LAB_14003ab98;
    }
    if (bVar1 != 0x54) goto LAB_14003a30a;
    puVar20 = (uint *)0x54;
    if ((uVar17 < 2) ||
       (uVar21 = (ulonglong)(pbVar7[1] - 0x41), uVar17 = uVar21, 0x22 < pbVar7[1] - 0x41)) {
switchD_14003a2d5_caseD_42:
      pbVar7 = pbVar7 + 1;
      *param_1 = (longlong)pbVar7;
      if ((byte *)param_1[1] == pbVar7) {
        bVar25 = false;
      }
      else {
        bVar25 = *pbVar7 == 0x76;
      }
      uVar8 = FUN_14003db40(param_1);
      if (((char)uVar8 == '\0') &&
         (local_60 = (undefined1 **)FUN_14003a260(param_1,uVar17,(ulonglong)puVar20,param_4),
         local_60 != (undefined1 **)0x0)) {
        if (bVar25) {
          ppuVar9 = (undefined1 **)FUN_14003df00((longlong)param_1,&local_60,puVar20,param_4);
        }
        else {
          ppuVar9 = (undefined1 **)FUN_14003dfc0((longlong)param_1,&local_60,puVar20,param_4);
        }
        goto LAB_14003ab4f;
      }
    }
    else {
      puVar20 = &switchD_14003a2d5::switchdataD_1400685d0;
      uVar17 = (longlong)&switchD_14003a2d5::switchdataD_1400685d0 +
               (longlong)(int)(&switchD_14003a2d5::switchdataD_1400685d0)[uVar21];
      switch(uVar21) {
      case 0:
        *param_1 = (longlong)(pbVar7 + 2);
        local_60 = (undefined1 **)FUN_14003ceb0(param_1);
        if (local_60 != (undefined1 **)0x0) {
          ppuVar9 = (undefined1 **)FUN_14003d780((longlong)param_1,&local_60,puVar20,param_4);
          goto LAB_14003ab4f;
        }
        break;
      default:
        goto switchD_14003a2d5_caseD_42;
      case 2:
        *param_1 = (longlong)(pbVar7 + 2);
        local_78 = FUN_14003ae30(param_1,uVar17,&switchD_14003a2d5::switchdataD_1400685d0,
                                 (undefined1 **)param_4);
        if (local_78 != (undefined1 **)0x0) {
          uVar8 = CONCAT71((int7)((ulonglong)puVar20 >> 8),1);
          plVar18 = param_1;
          FUN_14003ace0(&local_60,param_1,1);
          if (((CONCAT71(uStack_57,local_58) != 0) &&
              (pcVar14 = (char *)*param_1, pcVar14 != (char *)param_1[1])) && (*pcVar14 == '_')) {
            *param_1 = (longlong)(pcVar14 + 1);
            local_60 = FUN_14003ae30(param_1,plVar18,uVar8,(undefined1 **)param_4);
            if (local_60 != (undefined1 **)0x0) {
              ppuVar9 = (undefined1 **)FUN_14003dd90((longlong)param_1,&local_60,&local_78,param_4);
              goto LAB_14003ab4f;
            }
          }
        }
        break;
      case 7:
        *param_1 = (longlong)(pbVar7 + 2);
        local_60 = FUN_14003c760(param_1,(undefined1 *)0x0,&switchD_14003a2d5::switchdataD_1400685d0
                                 ,(undefined1 **)param_4);
        if (local_60 != (undefined1 **)0x0) {
          ppuVar9 = (undefined1 **)FUN_14003de40((longlong)param_1,&local_60,puVar20,param_4);
          goto LAB_14003ab4f;
        }
        break;
      case 8:
        *param_1 = (longlong)(pbVar7 + 2);
        local_60 = FUN_14003ae30(param_1,uVar17,&switchD_14003a2d5::switchdataD_1400685d0,
                                 (undefined1 **)param_4);
        if (local_60 != (undefined1 **)0x0) {
          ppuVar9 = (undefined1 **)FUN_14003d9c0((longlong)param_1,&local_60,puVar20,param_4);
          goto LAB_14003ab4f;
        }
        break;
      case 0x12:
        *param_1 = (longlong)(pbVar7 + 2);
        local_60 = FUN_14003ae30(param_1,uVar17,&switchD_14003a2d5::switchdataD_1400685d0,
                                 (undefined1 **)param_4);
        if (local_60 != (undefined1 **)0x0) {
          ppuVar9 = (undefined1 **)FUN_14003da80((longlong)param_1,&local_60,puVar20,param_4);
          goto LAB_14003ab4f;
        }
        break;
      case 0x13:
        *param_1 = (longlong)(pbVar7 + 2);
        local_60 = FUN_14003ae30(param_1,uVar17,&switchD_14003a2d5::switchdataD_1400685d0,
                                 (undefined1 **)param_4);
        if (local_60 != (undefined1 **)0x0) {
          ppuVar9 = (undefined1 **)FUN_14003d900((longlong)param_1,&local_60,puVar20,param_4);
          goto LAB_14003ab4f;
        }
        break;
      case 0x15:
        *param_1 = (longlong)(pbVar7 + 2);
        local_60 = FUN_14003ae30(param_1,uVar17,&switchD_14003a2d5::switchdataD_1400685d0,
                                 (undefined1 **)param_4);
        if (local_60 != (undefined1 **)0x0) {
          ppuVar9 = (undefined1 **)FUN_14003d840((longlong)param_1,&local_60,puVar20,param_4);
          goto LAB_14003ab4f;
        }
        break;
      case 0x16:
        *param_1 = (longlong)(pbVar7 + 2);
        local_60 = FUN_14003c760(param_1,(undefined1 *)0x0,&switchD_14003a2d5::switchdataD_1400685d0
                                 ,(undefined1 **)param_4);
        if (local_60 != (undefined1 **)0x0) {
          ppuVar9 = (undefined1 **)FUN_14003ad70((longlong)param_1,0x140063ba1,&local_60,param_4);
          goto LAB_14003ab4f;
        }
        break;
      case 0x22:
        *param_1 = (longlong)(pbVar7 + 2);
        uVar8 = FUN_14003db40(param_1);
        if ((((char)uVar8 == '\0') && (uVar8 = FUN_14003db40(param_1), (char)uVar8 == '\0')) &&
           (local_60 = (undefined1 **)FUN_14003a260(param_1,uVar17,(ulonglong)puVar20,param_4),
           local_60 != (undefined1 **)0x0)) {
          ppuVar9 = (undefined1 **)FUN_14003dcd0((longlong)param_1,&local_60,puVar20,param_4);
          goto LAB_14003ab4f;
        }
      }
    }
LAB_14003ab98:
    ppuVar9 = (undefined1 **)0x0;
  }
LAB_14003ab9a:
  FUN_14003d580(local_138);
  return (longlong)ppuVar9;
}



ulonglong FUN_1400195b0(uint *param_1,undefined8 *param_2,undefined1 (*param_3) [16],uint *param_4)

{
  char cVar1;
  undefined8 *puVar2;
  uint *puVar3;
  int iVar4;
  uint uVar5;
  ulonglong uVar6;
  undefined1 (*pauVar7) [16];
  longlong lVar8;
  uint uVar9;
  undefined8 uVar10;
  undefined8 *puVar11;
  char *pcVar12;
  undefined8 uVar13;
  undefined7 uVar15;
  undefined1 (*pauVar14) [16];
  uint *puVar16;
  bool bVar17;
  uint *local_60;
  undefined8 *local_58;
  char *local_50;
  uint local_48;
  uint local_44;
  
  local_50 = (char *)0x0;
  local_60 = (uint *)0x0;
  *param_2 = 0;
  pauVar14 = param_3;
  puVar16 = param_4;
  uVar6 = FUN_1400020d0(param_1,param_2,(longlong *)param_3,(longlong)param_4);
  if ((int)uVar6 != 0) {
    return uVar6;
  }
  bVar17 = true;
  uVar5 = (uint)param_3;
  if ((-1 < (short)param_3) && (DAT_14011ca2c != '\0')) {
    if (((ulonglong)param_3 & 0x10000) == 0) {
      bVar17 = DAT_14011ca2d == '\0';
    }
    else {
      bVar17 = false;
    }
  }
  if (((ulonglong)param_3 & 0x40000) == 0) {
    if (DAT_14011cb74 != 0) {
      uVar5 = uVar5 | 0x20000;
    }
  }
  else {
    uVar5 = uVar5 & 0xfffdffff;
  }
  local_58 = param_2;
  local_48 = uVar5 & 0xfff600e7;
  pauVar7 = (undefined1 (*) [16])FUN_140002c10(0x308);
  local_44 = 7;
  if (pauVar7 == (undefined1 (*) [16])0x0) {
    puVar11 = local_58;
  }
  else {
    uVar13 = 0x308;
    FUN_1400d1de0(pauVar7,0,0x308);
    if (!bVar17) {
      *(undefined8 *)(pauVar7[1] + 8) = 8;
    }
    *(uint *)(pauVar7[5] + 4) = -(uint)((uVar5 >> 0x19 & 1) != 0) | 0xff;
    *(undefined4 *)(pauVar7[2] + 8) = 2;
    pauVar7[6][0xd] = 0x6d;
    *(undefined1 **)pauVar7[2] = pauVar7[0x29] + 8;
    *(undefined4 *)pauVar7[0x1a] = 1;
    *(undefined2 *)(pauVar7[0x1a] + 4) = 0;
    *(undefined8 *)(pauVar7[10] + 8) = 0x7ffe0000c350;
    *(undefined8 *)pauVar7[0xb] = 1000;
    *(undefined8 *)(pauVar7[8] + 8) = 0x3b9aca003b9aca00;
    *(undefined8 *)pauVar7[9] = 0x3e8000007d0;
    *(undefined8 *)(pauVar7[9] + 8) = 0xee6b280000001f4;
    *(undefined8 *)pauVar7[10] = 0xa0000007f;
    *(undefined4 *)(pauVar7[0xb] + 4) = 0;
    pauVar7[6][1] = 1;
    pauVar7[6][6] = 0xff;
    *(undefined8 *)pauVar7[4] = DAT_14011cb50;
    *(undefined4 *)pauVar7[7] = 0;
    *(undefined ***)pauVar7[0xd] = &PTR_DAT_14011cc30;
    *(undefined8 *)pauVar7[3] = 0xe00480e0;
    *(undefined8 *)(pauVar7[0x26] + 8) = 0;
    *(undefined8 *)pauVar7[0x27] = 0;
    *(undefined8 *)(pauVar7[0x27] + 8) = 0;
    *(undefined8 *)pauVar7[0x22] = 0;
    *(undefined8 *)(pauVar7[0x22] + 8) = 0;
    *(undefined8 *)pauVar7[0x23] = 0;
    uVar15 = (undefined7)((ulonglong)uVar13 >> 8);
    FUN_140019d70((longlong *)pauVar7,(byte *)"BINARY",1,0,FUN_14009ba00,0);
    FUN_140019d70((longlong *)pauVar7,(byte *)"BINARY",3,0,FUN_14009ba00,0);
    FUN_140019d70((longlong *)pauVar7,(byte *)"BINARY",2,0,FUN_14009ba00,0);
    FUN_140019d70((longlong *)pauVar7,(byte *)"NOCASE",1,0,FUN_1400d0c60,0);
    pauVar14 = (undefined1 (*) [16])CONCAT71(uVar15,1);
    puVar16 = (uint *)0x0;
    FUN_140019d70((longlong *)pauVar7,(byte *)"RTRIM",1,0,FUN_1400d0d00,0);
    puVar11 = local_58;
    if (pauVar7[6][3] == '\0') {
      *(uint *)(pauVar7[4] + 0xc) = uVar5 & 0xfff600e7;
      if ((0x46U >> (uVar5 & 7) & 1) == 0) {
        uVar5 = 0x15;
        FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,
                      0x297ba);
      }
      else {
        uVar13 = FUN_1400c1960(param_4,param_1,&local_48,(longlong *)pauVar7,&local_50,&local_60);
        uVar5 = (uint)uVar13;
        if (uVar5 == 0) {
          puVar16 = (uint *)(*(longlong *)pauVar7[2] + 8);
          pauVar14 = pauVar7;
          uVar6 = FUN_140020ba0(*(longlong *)*pauVar7,local_50,(longlong)pauVar7,
                                (undefined8 *)puVar16,0,local_48 | 0x100);
          uVar5 = (uint)uVar6;
          if (uVar5 == 0) {
            puVar2 = *(undefined8 **)(*(longlong *)pauVar7[2] + 8);
            *(undefined8 *)(puVar2[1] + 8) = *puVar2;
            lVar8 = FUN_1400c2060(pauVar7);
            *(longlong *)(*(longlong *)pauVar7[2] + 0x18) = lVar8;
            if (pauVar7[6][3] == '\0') {
              FUN_14004dee0((longlong)pauVar7,*(byte *)(lVar8 + 0x71));
            }
            uVar10 = 0;
            uVar13 = FUN_1400c2060(pauVar7);
            puVar2 = *(undefined8 **)pauVar7[2];
            puVar2[7] = uVar13;
            *puVar2 = &DAT_1400ff83a;
            *(undefined1 *)(puVar2 + 2) = 3;
            puVar2[4] = &DAT_1400fdb2f;
            *(undefined1 *)(puVar2 + 6) = 1;
            pauVar7[6][0xd] = 0x76;
            if (pauVar7[6][3] != '\0') goto LAB_1400199be;
            *(undefined4 *)pauVar7[5] = 0;
            if (*(longlong *)pauVar7[0x19] != 0) {
              uVar10 = 0;
              FUN_140020a40((longlong *)pauVar7,0);
            }
            FUN_1400d0d70((longlong *)pauVar7,uVar10,pauVar14,puVar16);
            uVar5 = FUN_1400193b0((longlong)pauVar7,uVar10,pauVar14,puVar16);
            if ((uVar5 == 0) &&
               ((DAT_14011cbb8 == (code *)0x0 || (uVar5 = (*DAT_14011cbb8)(500), uVar5 == 0)))) {
              FUN_1400d0e50((longlong *)pauVar7);
              uVar5 = FUN_1400193b0((longlong)pauVar7,uVar10,pauVar14,puVar16);
              if (uVar5 != 0) goto LAB_140019996;
            }
            else {
              *(uint *)pauVar7[5] = uVar5;
              FUN_140020a40((longlong *)pauVar7,uVar5);
            }
            pauVar14 = (undefined1 (*) [16])(ulonglong)DAT_14011ca3c;
            puVar16 = (uint *)(ulonglong)DAT_14011ca40;
            FUN_1400173f0((longlong)pauVar7,(longlong *)0x0,DAT_14011ca3c,DAT_14011ca40);
            *(code **)(pauVar7[0x16] + 8) = FUN_140018e60;
            *(undefined8 *)pauVar7[0x17] = 1000;
          }
          else {
            uVar9 = 7;
            if (uVar5 != 0xc0a) {
              uVar9 = uVar5;
            }
            *(uint *)pauVar7[5] = uVar9;
            FUN_140020a40((longlong *)pauVar7,uVar9);
          }
          goto LAB_140019996;
        }
        if (((uVar5 == 7) && (uVar5 = 7, pauVar7[6][3] == '\0')) && (pauVar7[6][4] == '\0')) {
          pauVar7[6][3] = 1;
          if (0 < *(int *)(pauVar7[0xe] + 4)) {
            *(undefined4 *)(pauVar7[0x19] + 8) = 1;
          }
          *(int *)pauVar7[0x1a] = *(int *)pauVar7[0x1a] + 1;
          *(undefined2 *)(pauVar7[0x1a] + 4) = 0;
          if (*(longlong *)pauVar7[0x16] != 0) {
            *(undefined4 *)(*(longlong *)pauVar7[0x16] + 0x18) = 7;
          }
        }
      }
      puVar3 = local_60;
      pauVar14 = (undefined1 (*) [16])&DAT_1400fd3c2;
      if (local_60 == (uint *)0x0) {
        pauVar14 = (undefined1 (*) [16])0x0;
      }
      puVar16 = local_60;
      FUN_14000a390((longlong *)pauVar7,uVar5,(longlong)pauVar14);
      if (puVar3 != (uint *)0x0) {
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(puVar3);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar3);
      }
    }
LAB_140019996:
    cVar1 = pauVar7[6][0xd];
    if (((cVar1 != 'm') && (cVar1 != 'v')) && (cVar1 != -0x46)) {
      FUN_140005f90(0x15,(undefined1 (*) [16])"API call with %s database connection pointer",
                    2.65303007563209e-314,puVar16);
      FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,
                    0x294f3);
      uVar6 = 0x15;
LAB_140019a20:
      pauVar7[6][0xd] = 0xba;
      goto LAB_140019a24;
    }
    if (pauVar7[6][3] == '\0') {
      uVar5 = *(uint *)(pauVar7[5] + 4) & *(uint *)pauVar7[5];
      uVar6 = (ulonglong)uVar5;
      if ((char)uVar5 != '\a') {
        if (uVar5 == 0) {
          uVar6 = 0;
          goto LAB_140019a24;
        }
        goto LAB_140019a20;
      }
      local_44 = uVar5;
    }
  }
LAB_1400199be:
  FUN_140017ac0((longlong *)pauVar7,0,pauVar14,puVar16);
  pauVar7 = (undefined1 (*) [16])0x0;
  uVar6 = (ulonglong)local_44;
LAB_140019a24:
  *puVar11 = pauVar7;
  if (local_50 != (char *)0x0) {
    for (pcVar12 = local_50 + -4;
        ((pcVar12[3] != '\0' || (pcVar12[2] != '\0')) ||
        ((pcVar12[1] != '\0' || (*pcVar12 != '\0')))); pcVar12 = pcVar12 + -1) {
    }
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(pcVar12);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pcVar12);
  }
  return uVar6;
}


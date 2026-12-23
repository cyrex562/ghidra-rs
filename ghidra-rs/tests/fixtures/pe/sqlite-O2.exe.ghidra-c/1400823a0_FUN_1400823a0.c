
longlong FUN_1400823a0(longlong param_1,undefined8 *param_2,undefined8 param_3,double param_4)

{
  undefined8 *puVar1;
  uint uVar2;
  longlong lVar3;
  undefined8 *puVar4;
  undefined1 (*pauVar5) [16];
  ulonglong uVar6;
  undefined *puVar7;
  char *pcVar8;
  undefined1 (*pauVar9) [16];
  uint uVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  uint local_44;
  
  uVar2 = (uint)*(short *)((longlong)param_2 + 0x36);
  if (0 < (int)uVar2) {
    puVar4 = (undefined8 *)param_2[1];
    iVar14 = 0;
    if (*(short *)((longlong)param_2 + 0x36) != 1) {
      iVar13 = 0;
      param_4 = 0.0;
LAB_140082400:
      pcVar8 = (char *)*puVar4;
      iVar11 = 0;
      do {
        if (*pcVar8 == '\"') {
          iVar11 = iVar11 + 1;
        }
        else if (*pcVar8 == '\0') goto code_r0x000140082429;
        iVar11 = iVar11 + 1;
        pcVar8 = pcVar8 + 1;
      } while( true );
    }
    iVar13 = 0;
    goto LAB_140082471;
  }
  iVar13 = 2;
  goto LAB_1400824a4;
code_r0x000140082429:
  pcVar8 = (char *)puVar4[3];
  iVar12 = 0;
  do {
    if (*pcVar8 == '\"') {
      iVar12 = iVar12 + 1;
    }
    else if (*pcVar8 == '\0') break;
    iVar12 = iVar12 + 1;
    pcVar8 = pcVar8 + 1;
  } while( true );
  iVar13 = iVar11 + iVar13 + iVar12 + 0xe;
  puVar4 = puVar4 + 6;
  uVar10 = SUB84(param_4,0) + 2;
  param_4 = (double)(ulonglong)uVar10;
  if (uVar10 == (uVar2 & 0x7ffe)) goto code_r0x00014008246d;
  goto LAB_140082400;
code_r0x00014008246d:
  if ((uVar2 & 1) != 0) {
LAB_140082471:
    pcVar8 = (char *)*puVar4;
    do {
      if (*pcVar8 == '\"') {
        iVar14 = iVar14 + 1;
      }
      else if (*pcVar8 == '\0') goto code_r0x000140082499;
      iVar14 = iVar14 + 1;
      pcVar8 = pcVar8 + 1;
    } while( true );
  }
  goto LAB_1400824a0;
code_r0x000140082499:
  iVar13 = iVar13 + iVar14 + 7;
LAB_1400824a0:
  iVar13 = iVar13 + 2;
LAB_1400824a4:
  pcVar8 = (char *)*param_2;
  iVar14 = 0;
  do {
    if (*pcVar8 == '\"') {
      iVar14 = iVar14 + 1;
    }
    else if (*pcVar8 == '\0') {
      iVar13 = iVar13 + iVar14;
      pauVar5 = (undefined1 (*) [16])&DAT_14010527b;
      if (iVar13 < 0x32) {
        pauVar5 = (undefined1 (*) [16])&DAT_140105275;
      }
      puVar7 = &DAT_140105280;
      if (iVar13 < 0x32) {
        puVar7 = &DAT_1400fe95d;
      }
      iVar14 = iVar13 + uVar2 * 6 + 0x23;
      lVar3 = FUN_140002c10((longlong)iVar14);
      if (lVar3 == 0) {
        if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
          *(undefined1 *)(param_1 + 99) = 1;
          if (0 < *(int *)(param_1 + 0xe4)) {
            *(undefined4 *)(param_1 + 0x198) = 1;
          }
          *(int *)(param_1 + 0x1a0) = *(int *)(param_1 + 0x1a0) + 1;
          *(undefined2 *)(param_1 + 0x1a4) = 0;
          if (*(longlong *)(param_1 + 0x160) != 0) {
            *(undefined4 *)(*(longlong *)(param_1 + 0x160) + 0x18) = 7;
          }
        }
      }
      else {
        FUN_140005f30(iVar14,lVar3,(undefined1 (*) [16])"CREATE TABLE ",param_4);
        local_44 = FUN_1400d1d60(lVar3);
        local_44 = local_44 & 0x3fffffff;
        FUN_14008a0a0(lVar3,(int *)&local_44,(byte *)*param_2);
        *(undefined1 *)(lVar3 + (int)local_44) = 0x28;
        uVar6 = (longlong)(int)local_44 + 1;
        if (0 < *(short *)((longlong)param_2 + 0x36)) {
          puVar4 = (undefined8 *)param_2[1];
          pauVar9 = (undefined1 (*) [16])&DAT_140105277;
          if (iVar13 < 0x32) {
            pauVar9 = (undefined1 (*) [16])&DAT_1400fd294;
          }
          FUN_140005f30(iVar14 - (int)uVar6,uVar6 + lVar3,pauVar9,param_4);
          uVar2 = FUN_1400d1d60(uVar6 + lVar3);
          local_44 = (uVar2 & 0x3fffffff) + (int)uVar6;
          FUN_14008a0a0(lVar3,(int *)&local_44,(byte *)*puVar4);
          puVar1 = *(undefined8 **)
                    ("cannot have both ON and USING clauses in the same join" +
                    (longlong)*(char *)((longlong)puVar4 + 0xc) * 8 + 0x21);
          if (puVar1 == (undefined8 *)0x0) {
            uVar2 = 0;
          }
          else {
            uVar2 = FUN_1400d1d60((longlong)puVar1);
            uVar2 = uVar2 & 0x3fffffff;
          }
          uVar10 = local_44;
          FUN_1400d2d90((undefined8 *)((int)local_44 + lVar3),puVar1,(ulonglong)uVar2);
          uVar6 = (ulonglong)(uVar2 + uVar10);
          if (1 < *(short *)((longlong)param_2 + 0x36)) {
            pcVar8 = (char *)((longlong)puVar4 + 0x24);
            iVar13 = 1;
            do {
              iVar11 = (int)uVar6;
              FUN_140005f30(iVar14 - iVar11,lVar3 + iVar11,pauVar5,param_4);
              uVar2 = FUN_1400d1d60(lVar3 + iVar11);
              local_44 = iVar11 + (uVar2 & 0x3fffffff);
              FUN_14008a0a0(lVar3,(int *)&local_44,*(byte **)(pcVar8 + -0xc));
              puVar4 = *(undefined8 **)
                        ("cannot have both ON and USING clauses in the same join" +
                        (longlong)*pcVar8 * 8 + 0x21);
              if (puVar4 == (undefined8 *)0x0) {
                uVar2 = 0;
              }
              else {
                uVar2 = FUN_1400d1d60((longlong)puVar4);
                uVar2 = uVar2 & 0x3fffffff;
              }
              uVar10 = local_44;
              FUN_1400d2d90((undefined8 *)((int)local_44 + lVar3),puVar4,(ulonglong)uVar2);
              local_44 = uVar2 + uVar10;
              uVar6 = (ulonglong)local_44;
              iVar13 = iVar13 + 1;
              pcVar8 = pcVar8 + 0x18;
            } while (iVar13 < *(short *)((longlong)param_2 + 0x36));
          }
        }
        FUN_140005f30(iVar14 - (int)uVar6,lVar3 + (int)uVar6,(undefined1 (*) [16])&DAT_1400fd3c2,
                      (double)puVar7);
      }
      return lVar3;
    }
    iVar14 = iVar14 + 1;
    pcVar8 = pcVar8 + 1;
  } while( true );
}


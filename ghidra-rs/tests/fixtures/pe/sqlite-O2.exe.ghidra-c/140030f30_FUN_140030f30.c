
ulonglong FUN_140030f30(ulonglong *param_1,longlong *param_2,undefined8 param_3,longlong *param_4)

{
  char cVar1;
  longlong lVar2;
  code *pcVar3;
  bool bVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  undefined *puVar10;
  longlong *plVar11;
  ulonglong *puVar12;
  longlong *plVar13;
  longlong **pplVar14;
  int *piVar15;
  longlong lVar16;
  longlong *plVar17;
  longlong lVar18;
  undefined4 uVar19;
  longlong *local_68;
  ulonglong *local_60;
  longlong *local_58;
  ulonglong local_50;
  int local_48;
  uint local_44;
  
  uVar8 = param_1[0x48];
  param_1[0x48] = 0;
  lVar16 = 0;
  while (lVar16 < *(int *)((longlong)param_1 + 0x21c)) {
    plVar13 = *(longlong **)(*(longlong *)(uVar8 + lVar16 * 8) + 0x10);
    uVar9 = 0;
    if ((plVar13 != (longlong *)0x0) && (*(code **)(*plVar13 + 0x78) != (code *)0x0)) {
      uVar5 = (**(code **)(*plVar13 + 0x78))(plVar13);
      uVar9 = (ulonglong)uVar5;
      FUN_1400325d0(param_2,(longlong)plVar13);
    }
    lVar16 = lVar16 + 1;
    if ((int)uVar9 != 0) {
      param_1[0x48] = uVar8;
      return uVar9;
    }
  }
  param_1[0x48] = uVar8;
  lVar16 = 0;
  local_50 = local_50 & 0xffffffff00000000;
  bVar4 = false;
  while (lVar16 < (int)param_1[5]) {
    uVar8 = param_1[4];
    plVar13 = *(longlong **)(uVar8 + 8 + lVar16 * 0x20);
    uVar9 = 0;
    if ((plVar13 != (longlong *)0x0) && ((char)plVar13[2] == '\x02')) {
      plVar11 = (longlong *)plVar13[1];
      plVar11[1] = *plVar13;
      lVar18 = *plVar11;
      if ((*(char *)(uVar8 + lVar16 * 0x20 + 0x10) != '\x01') &&
         (((0x34UL >> ((ulonglong)*(byte *)(lVar18 + 9) & 0x3f) & 1) == 0 &&
          (*(char *)(lVar18 + 0x10) == '\0')))) {
        local_50 = CONCAT44(local_50._4_4_,(int)local_50 + (uint)(*(char *)(lVar18 + 0x14) == '\0'))
        ;
      }
      if (*(uint *)(lVar18 + 0x30) != 0) {
        return (ulonglong)*(uint *)(lVar18 + 0x30);
      }
      bVar4 = true;
      if (*(longlong *)(lVar18 + 0x120) == 0) {
        while( true ) {
          if ((3 < *(byte *)(lVar18 + 0x16)) && (*(byte *)(lVar18 + 0x16) != 5)) goto LAB_140030ff0;
          if (*(char *)(lVar18 + 0x11) != '\0') goto LAB_140030fdd;
          uVar5 = (**(code **)(**(longlong **)(lVar18 + 0x48) + 0x38))();
          if (uVar5 != 5) break;
          iVar6 = (**(code **)(lVar18 + 0xe0))(*(undefined8 *)(lVar18 + 0xe8));
          if (iVar6 == 0) {
            return 5;
          }
        }
        if (uVar5 == 0) {
LAB_140030fdd:
          *(undefined1 *)(lVar18 + 0x16) = 4;
        }
        else {
          uVar9 = (ulonglong)uVar5;
        }
      }
    }
LAB_140030ff0:
    lVar16 = lVar16 + 1;
    if ((int)uVar9 != 0) {
      return uVar9;
    }
  }
  if (((bVar4) && ((code *)param_1[0x24] != (code *)0x0)) &&
     (iVar6 = (*(code *)param_1[0x24])(param_1[0x23]), iVar6 != 0)) {
    return 0x213;
  }
  lVar16 = **(longlong **)(*(longlong *)(param_1[4] + 8) + 8);
  cVar1 = *(char *)(lVar16 + 0x13);
  if (cVar1 == '\0') {
    puVar10 = *(undefined **)(lVar16 + 0xd0);
    if (puVar10 != (undefined *)0x0) goto LAB_14003114f;
  }
  else {
    puVar10 = &DAT_1400fe6b6;
LAB_14003114f:
    uVar8 = FUN_1400d1d60((longlong)puVar10);
    if (((uVar8 & 0x3fffffff) != 0) && (1 < (int)local_50)) {
      uVar8 = *param_1;
      if (cVar1 == '\0') {
        puVar10 = *(undefined **)(lVar16 + 0xd0);
        local_68 = (longlong *)0x0;
        if (puVar10 != (undefined *)0x0) goto LAB_140031222;
        puVar10 = (undefined *)0x0;
        uVar9 = 0;
      }
      else {
        puVar10 = &DAT_1400fe6b6;
LAB_140031222:
        local_68 = (longlong *)0x0;
        uVar5 = FUN_1400d1d60((longlong)puVar10);
        uVar9 = (ulonglong)(uVar5 & 0x3fffffff);
      }
      uVar19 = 0;
      plVar13 = (longlong *)0x0;
      local_60 = (ulonglong *)FUN_140011980();
      if (local_60 == (ulonglong *)0x0) {
        return 7;
      }
      lVar16 = (longlong)local_60 + uVar9 + 4;
      plVar11 = (longlong *)((longlong)local_60 + 4);
      FUN_140006080(4,(longlong)&local_44,plVar13,(longlong)puVar10);
      uVar9 = CONCAT44(uVar19,local_44) & 0xffffffff000000ff;
      FUN_140005f30(0xd,lVar16,(undefined1 (*) [16])"-mj%06X9%02X",
                    (double)(ulonglong)(local_44 >> 8));
      piVar15 = &local_48;
      local_58 = plVar11;
      local_50 = uVar8;
      uVar5 = (**(code **)(uVar8 + 0x38))(uVar8,plVar11,0,&local_48,uVar9);
      plVar13 = local_58;
      uVar19 = (undefined4)(uVar9 >> 0x20);
      uVar8 = (ulonglong)uVar5;
      if ((uVar5 == 0) && (local_48 != 0)) {
        plVar11 = local_58;
        FUN_140005f90(0xd,(undefined1 (*) [16])"MJ collide: %s",(double)local_58,piVar15);
        FUN_140006080(4,(longlong)&local_44,plVar11,(longlong)piVar15);
        uVar9 = CONCAT44(uVar19,local_44) & 0xffffffff000000ff;
        FUN_140005f30(0xd,lVar16,(undefined1 (*) [16])"-mj%06X9%02X",
                      (double)(ulonglong)(local_44 >> 8));
        plVar11 = (longlong *)0x0;
        piVar15 = &local_48;
        uVar5 = (**(code **)(local_50 + 0x38))(local_50,plVar13,0,&local_48,uVar9);
        uVar8 = (ulonglong)uVar5;
        if ((uVar5 == 0) && (local_48 != 0)) {
          uVar5 = 1;
          do {
            plVar13 = local_58;
            uVar19 = (undefined4)(uVar9 >> 0x20);
            uVar5 = uVar5 + 1;
            if (100 < uVar5) {
              FUN_140005f90(0xd,(undefined1 (*) [16])"MJ delete: %s",(double)local_58,piVar15);
              if (*(code **)(local_50 + 0x30) != (code *)0x0) {
                (**(code **)(local_50 + 0x30))(local_50,plVar13,0);
              }
              goto LAB_1400313a3;
            }
            FUN_140006080(4,(longlong)&local_44,plVar11,(longlong)piVar15);
            uVar9 = CONCAT44(uVar19,local_44) & 0xffffffff000000ff;
            FUN_140005f30(0xd,lVar16,(undefined1 (*) [16])"-mj%06X9%02X",
                          (double)(ulonglong)(local_44 >> 8));
            plVar11 = (longlong *)0x0;
            piVar15 = &local_48;
            uVar7 = (**(code **)(local_50 + 0x38))(local_50,local_58,0,&local_48,uVar9);
            uVar8 = (ulonglong)uVar7;
          } while ((uVar7 == 0) && (local_48 != 0));
        }
      }
      if ((int)uVar8 != 0) {
LAB_1400313ce:
        puVar12 = local_60;
        if (param_1 != (ulonglong *)0x0) {
LAB_1400313d7:
          if (param_1[0x60] != 0) {
            FUN_14001cf80((longlong)param_1,(ulonglong)puVar12);
            return uVar8;
          }
          if (puVar12 < (ulonglong *)param_1[0x3e]) {
            if ((ulonglong *)param_1[0x3c] <= puVar12) {
              *puVar12 = param_1[0x3b];
              param_1[0x3b] = (ulonglong)puVar12;
              return uVar8;
            }
            if ((ulonglong *)param_1[0x3d] <= puVar12) {
              *puVar12 = param_1[0x39];
              param_1[0x39] = (ulonglong)puVar12;
              return uVar8;
            }
          }
        }
        if (DAT_14011ca28 != 0) {
          iVar6 = (*DAT_14011ca60)(puVar12);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar12);
        return uVar8;
      }
LAB_1400313a3:
      pplVar14 = &local_68;
      plVar11 = (longlong *)0x4016;
      uVar5 = FUN_140032510(local_50,local_58,pplVar14,0x4016,0);
      plVar13 = local_68;
      uVar8 = (ulonglong)uVar5;
      if (uVar5 != 0) goto LAB_1400313ce;
      iVar6 = (int)param_1[5];
      if (0 < iVar6) {
        lVar18 = 8;
        plVar17 = (longlong *)0x0;
        lVar16 = 0;
        do {
          lVar2 = *(longlong *)(param_1[4] + lVar18);
          if (((lVar2 != 0) && (*(char *)(lVar2 + 0x10) == '\x02')) &&
             (lVar2 = *(longlong *)(**(longlong **)(lVar2 + 8) + 0xd8), lVar2 != 0)) {
            uVar5 = FUN_1400d1d60(lVar2);
            pplVar14 = (longlong **)(ulonglong)((uVar5 & 0x3fffffff) + 1);
            plVar11 = plVar17;
            uVar5 = (**(code **)(*plVar13 + 0x18))(plVar13,lVar2);
            if (uVar5 != 0) {
              uVar8 = (ulonglong)uVar5;
              if (*plVar13 != 0) {
                (**(code **)(*plVar13 + 8))(plVar13);
                *plVar13 = 0;
              }
              uVar9 = local_50;
              plVar11 = local_58;
              puVar12 = local_60;
              if (DAT_14011ca28 != 0) {
                iVar6 = (*DAT_14011ca60)(plVar13);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(plVar13);
              pcVar3 = *(code **)(uVar9 + 0x30);
              if (pcVar3 != (code *)0x0) {
                (*pcVar3)(uVar9,plVar11,0);
              }
              goto LAB_1400313d7;
            }
            uVar5 = FUN_1400d1d60(lVar2);
            plVar17 = (longlong *)((longlong)plVar17 + (ulonglong)(uVar5 & 0x3fffffff) + 1);
            iVar6 = (int)param_1[5];
          }
          lVar16 = lVar16 + 1;
          lVar18 = lVar18 + 0x20;
        } while (lVar16 < iVar6);
      }
      uVar8 = (**(code **)(*plVar13 + 0x60))(plVar13);
      puVar12 = local_60;
      if (((uVar8 & 0x400) == 0) && (uVar5 = (**(code **)(*plVar13 + 0x28))(plVar13,2), uVar5 != 0))
      {
        FUN_1400320b0(plVar13);
        if (*(code **)(local_50 + 0x30) != (code *)0x0) {
          (**(code **)(local_50 + 0x30))(local_50,local_58,0);
        }
        FUN_140001fc0((longlong)param_1,puVar12);
        return (ulonglong)uVar5;
      }
      uVar8 = local_50;
      plVar17 = local_58;
      lVar18 = 8;
      lVar16 = -1;
      while (lVar16 = lVar16 + 1, lVar16 < (int)param_1[5]) {
        if (*(longlong **)(param_1[4] + lVar18) == (longlong *)0x0) {
          uVar9 = 0;
        }
        else {
          uVar9 = FUN_14000c080(*(longlong **)(param_1[4] + lVar18),(char *)plVar17,pplVar14,plVar11
                               );
          uVar9 = uVar9 & 0xffffffff;
        }
        lVar18 = lVar18 + 0x20;
        if ((int)uVar9 != 0) {
          FUN_1400320b0(plVar13);
          FUN_140001fc0((longlong)param_1,local_60);
          return uVar9;
        }
      }
      FUN_1400320b0(plVar13);
      pcVar3 = *(code **)(uVar8 + 0x30);
      if (pcVar3 == (code *)0x0) {
        FUN_140001fc0((longlong)param_1,local_60);
      }
      else {
        uVar5 = (*pcVar3)(uVar8,plVar17,1);
        FUN_140001fc0((longlong)param_1,local_60);
        if (uVar5 != 0) {
          return (ulonglong)uVar5;
        }
      }
      if (DAT_14011ea70 != (code *)0x0) {
        (*DAT_14011ea70)();
      }
      iVar6 = (int)param_1[5];
      if (0 < iVar6) {
        lVar18 = 8;
        lVar16 = 0;
        do {
          if (*(longlong **)(param_1[4] + lVar18) != (longlong *)0x0) {
            FUN_14000bf60(*(longlong **)(param_1[4] + lVar18),1);
            iVar6 = (int)param_1[5];
          }
          lVar16 = lVar16 + 1;
          lVar18 = lVar18 + 0x20;
        } while (lVar16 < iVar6);
      }
      if (DAT_14011ea78 != (code *)0x0) {
        (*DAT_14011ea78)();
      }
      goto LAB_140031718;
    }
  }
  lVar18 = 8;
  lVar16 = -1;
  while (lVar16 = lVar16 + 1, lVar16 < (int)param_1[5]) {
    if (*(longlong **)(param_1[4] + lVar18) == (longlong *)0x0) {
      uVar8 = 0;
    }
    else {
      uVar8 = FUN_14000c080(*(longlong **)(param_1[4] + lVar18),(char *)0x0,param_3,param_4);
      uVar8 = uVar8 & 0xffffffff;
    }
    lVar18 = lVar18 + 0x20;
    if ((int)uVar8 != 0) {
      return uVar8;
    }
  }
  lVar18 = 8;
  lVar16 = -1;
  while (lVar16 = lVar16 + 1, lVar16 < (int)param_1[5]) {
    if (*(longlong **)(param_1[4] + lVar18) == (longlong *)0x0) {
      uVar8 = 0;
    }
    else {
      uVar5 = FUN_14000bf60(*(longlong **)(param_1[4] + lVar18),0);
      uVar8 = (ulonglong)uVar5;
    }
    lVar18 = lVar18 + 0x20;
    if ((int)uVar8 != 0) {
      return uVar8;
    }
  }
LAB_140031718:
  FUN_140032310((longlong)param_1,0x80);
  return 0;
}


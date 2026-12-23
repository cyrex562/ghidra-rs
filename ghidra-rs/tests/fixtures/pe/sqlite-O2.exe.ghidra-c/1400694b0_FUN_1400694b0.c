
void FUN_1400694b0(longlong *param_1,int *param_2,int param_3)

{
  byte bVar1;
  byte bVar2;
  longlong *plVar3;
  longlong lVar4;
  undefined8 *puVar5;
  undefined8 uVar6;
  bool bVar7;
  uint uVar8;
  undefined8 *puVar9;
  code *pcVar10;
  longlong *plVar11;
  longlong lVar12;
  int iVar13;
  char *pcVar14;
  ulonglong uVar15;
  longlong lVar16;
  uint uVar17;
  undefined4 uVar18;
  longlong lVar19;
  
  plVar3 = (longlong *)*param_1;
  if (*(char *)((longlong)plVar3 + 99) != '\0') goto LAB_1400694d1;
  if (*(char *)((longlong)plVar3 + 0xc5) == '\0') {
    uVar17 = *(uint *)((longlong)plVar3 + 0x2c);
    lVar16 = *(longlong *)(plVar3[4] + 0x18);
    *(undefined1 *)(plVar3 + 0xc) = *(undefined1 *)(lVar16 + 0x71);
    if (((*(byte *)(lVar16 + 0x72) & 1) == 0) &&
       (uVar8 = FUN_140043ae0(plVar3,0,(ulonglong *)(param_1 + 1),(longlong *)0x0), uVar8 != 0)) {
LAB_1400695cc:
      *(uint *)(param_1 + 3) = uVar8;
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      goto LAB_1400694d1;
    }
    uVar15 = (ulonglong)(int)plVar3[5];
    if (1 < (longlong)uVar15) {
      lVar16 = uVar15 * 0x20 + -8;
      do {
        if (((*(byte *)(*(longlong *)(plVar3[4] + lVar16) + 0x72) & 1) == 0) &&
           (uVar8 = FUN_140043ae0(plVar3,(ulonglong)((int)uVar15 - 1),(ulonglong *)(param_1 + 1),
                                  (longlong *)0x0), uVar8 != 0)) goto LAB_1400695cc;
        lVar16 = lVar16 + -0x20;
        bVar7 = 2 < uVar15;
        uVar15 = uVar15 - 1;
      } while (bVar7);
    }
    if ((uVar17 & 1) == 0) {
      *(byte *)((longlong)plVar3 + 0x2c) = *(byte *)((longlong)plVar3 + 0x2c) & 0xfe;
    }
    if (*(char *)((longlong)plVar3 + 0x6b) != '\0') {
      *(byte *)((longlong)plVar3 + 0x2c) = *(byte *)((longlong)plVar3 + 0x2c) | 0x10;
    }
  }
  lVar16 = *(longlong *)(param_2 + 4);
  puVar9 = (undefined8 *)FUN_14004f0d0((longlong)plVar3,*(byte **)(param_2 + 6),lVar16);
  if (puVar9 == (undefined8 *)0x0) {
    if (param_3 == 0) {
      FUN_1400117e0(param_1);
      *(undefined1 *)((longlong)param_1 + 0x1d) = 1;
    }
    else {
      lVar4 = *param_1;
      iVar13 = *(int *)(lVar4 + 0x28);
      if (0 < iVar13) {
        lVar19 = 0;
        do {
          if (*(longlong *)(*(longlong *)(lVar4 + 0x20) + 8 + lVar19 * 0x20) != 0) {
            if (lVar16 != 0) {
              lVar12 = 0;
              do {
                bVar1 = *(byte *)(lVar16 + lVar12);
                bVar2 = *(byte *)(*(longlong *)(*(longlong *)(lVar4 + 0x20) + lVar19 * 0x20) +
                                 lVar12);
                if (bVar1 == bVar2) {
                  if ((ulonglong)bVar1 == 0) break;
                }
                else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) goto LAB_140069624;
                lVar12 = lVar12 + 1;
              } while( true );
            }
            plVar11 = (longlong *)param_1[0x14];
            if ((longlong *)param_1[0x14] == (longlong *)0x0) {
              plVar11 = param_1;
            }
            if (((*(uint *)((longlong)plVar11 + 0x74) >> ((uint)lVar19 & 0x1f) & 1) == 0) &&
               (*(uint *)((longlong)plVar11 + 0x74) =
                     *(uint *)((longlong)plVar11 + 0x74) | 1 << ((byte)lVar19 & 0x1f), lVar19 == 1))
            {
              FUN_140020ab0(plVar11);
              iVar13 = *(int *)(lVar4 + 0x28);
            }
          }
LAB_140069624:
          lVar19 = lVar19 + 1;
        } while (lVar19 < iVar13);
      }
      FUN_140080c30(param_1);
      *(undefined1 *)((longlong)param_1 + 0x1d) = 1;
    }
    goto LAB_1400694d1;
  }
  if ((*(byte *)((longlong)puVar9 + 100) & 3) != 0) {
    FUN_1400117e0(param_1);
    goto LAB_1400694d1;
  }
  if (puVar9[6] == 0) {
    uVar17 = 0xffff8000;
  }
  else {
    plVar11 = (longlong *)(plVar3[4] + 0x18);
    uVar17 = 0xffffffff;
    do {
      uVar17 = uVar17 + 1;
      lVar16 = *plVar11;
      plVar11 = plVar11 + 4;
    } while (lVar16 != puVar9[6]);
  }
  pcVar14 = "sqlite_master";
  if (uVar17 == 1) {
    pcVar14 = "sqlite_temp_master";
  }
  lVar16 = *param_1;
  pcVar10 = *(code **)(lVar16 + 0x1f8);
  if (pcVar10 != (code *)0x0) {
    puVar5 = (undefined8 *)puVar9[3];
    uVar6 = *(undefined8 *)(plVar3[4] + (longlong)(int)uVar17 * 0x20);
    if ((*(char *)(lVar16 + 0xc5) == '\0') && (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
      uVar8 = (*pcVar10)(*(undefined8 *)(lVar16 + 0x200),9,pcVar14,0,uVar6,param_1[0x2a]);
      if (uVar8 == 1) {
LAB_1400698df:
        uVar18 = 0x17;
      }
      else {
        if ((uVar8 & 0xfffffffd) == 0) {
          if (uVar8 != 0) goto LAB_1400694d1;
          lVar16 = *param_1;
          pcVar10 = *(code **)(lVar16 + 0x1f8);
          if (pcVar10 == (code *)0x0) goto LAB_140069795;
          goto LAB_140069778;
        }
LAB_1400698f5:
        uVar18 = 1;
      }
      FUN_1400117e0(param_1);
      *(undefined4 *)(param_1 + 3) = uVar18;
      goto LAB_1400694d1;
    }
LAB_140069778:
    if ((*(char *)(lVar16 + 0xc5) == '\0') && (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
      uVar8 = (*pcVar10)(*(undefined8 *)(lVar16 + 0x200),(uVar17 == 1) * '\x02' + '\n',*puVar9,
                         *puVar5,uVar6,param_1[0x2a]);
      if (uVar8 == 1) goto LAB_1400698df;
      if ((uVar8 & 0xfffffffd) != 0) goto LAB_1400698f5;
      if (uVar8 != 0) goto LAB_1400694d1;
    }
  }
LAB_140069795:
  plVar11 = (longlong *)param_1[2];
  if (plVar11 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar11 = FUN_1400119b0(param_1);
    if (plVar11 == (longlong *)0x0) goto LAB_1400694d1;
  }
  FUN_140080d00(param_1,1,uVar17);
  FUN_140082750(param_1,"DELETE FROM %Q.sqlite_master WHERE name=%Q AND type=\'index\'",
                *(undefined8 *)(plVar3[4] + (longlong)(int)uVar17 * 0x20),*puVar9);
  FUN_14008be50(param_1,uVar17);
  FUN_140082990(param_1,uVar17);
  FUN_14008cc30(param_1,*(uint *)(puVar9 + 0xb),uVar17);
  FUN_140073cc0(plVar11,0x96,uVar17,0,0,(longlong *)*puVar9,0);
LAB_1400694d1:
  FUN_1400504b0((longlong)plVar3,param_2);
  return;
}


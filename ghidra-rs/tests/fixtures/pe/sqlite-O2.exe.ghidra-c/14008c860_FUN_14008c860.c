
void FUN_14008c860(longlong *param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  byte bVar2;
  longlong lVar3;
  byte *pbVar4;
  undefined8 uVar5;
  longlong *plVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  uint *puVar10;
  code *pcVar11;
  longlong *plVar12;
  byte *pbVar13;
  int iVar14;
  undefined4 uVar15;
  uint *puVar16;
  longlong lVar17;
  char *pcVar18;
  
  lVar3 = *param_1;
  if (param_2[5] == 0) {
    iVar14 = -0x8000;
  }
  else {
    plVar12 = (longlong *)(*(longlong *)(lVar3 + 0x20) + 0x18);
    iVar14 = -1;
    do {
      iVar14 = iVar14 + 1;
      lVar17 = *plVar12;
      plVar12 = plVar12 + 4;
    } while (lVar17 != param_2[5]);
  }
  pbVar4 = (byte *)param_2[1];
  lVar17 = param_2[6];
  puVar16 = (uint *)(lVar17 + 8);
  if (*(longlong *)(lVar17 + 0x18) == 0) {
    puVar10 = (uint *)(lVar17 + 0xc);
  }
  else {
    bVar2 = *pbVar4;
    if (bVar2 == 0) {
      uVar7 = 0;
    }
    else {
      uVar7 = 0;
      pbVar13 = pbVar4;
      do {
        pbVar13 = pbVar13 + 1;
        uVar7 = ((byte)(&DAT_1400fd2b0)[bVar2] + uVar7) * -0x61c8864f;
        bVar2 = *pbVar13;
      } while (bVar2 != 0);
    }
    puVar16 = (uint *)(*(longlong *)(lVar17 + 0x18) +
                      ((ulonglong)uVar7 % (ulonglong)*puVar16) * 0x10);
    puVar10 = puVar16;
  }
  uVar7 = *puVar10;
  puVar10 = (uint *)&DAT_14011eb38;
  if (uVar7 != 0) {
    puVar16 = puVar16 + 2;
LAB_14008c935:
    puVar16 = *(uint **)puVar16;
    uVar7 = uVar7 - 1;
    lVar17 = 0;
    do {
      bVar2 = *(byte *)(*(longlong *)(puVar16 + 6) + lVar17);
      if (bVar2 == pbVar4[lVar17]) {
        if ((ulonglong)bVar2 == 0) {
          puVar10 = puVar16;
          break;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[pbVar4[lVar17]]) goto LAB_14008c980;
      lVar17 = lVar17 + 1;
    } while( true );
  }
LAB_14008c989:
  if (*(undefined8 **)(puVar10 + 4) == (undefined8 *)0x0) goto LAB_14008c9fb;
  pcVar11 = *(code **)(lVar3 + 0x1f8);
  pcVar18 = "sqlite_master";
  if (iVar14 == 1) {
    pcVar18 = "sqlite_temp_master";
  }
  if (pcVar11 == (code *)0x0) goto LAB_14008c9fb;
  uVar5 = *(undefined8 *)(*(longlong *)(lVar3 + 0x20) + (longlong)iVar14 * 0x20);
  if ((*(char *)(lVar3 + 0xc5) == '\0') && (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
    uVar7 = (*pcVar11)(*(undefined8 *)(lVar3 + 0x200),(iVar14 != 1) * '\x02' + '\x0e',*param_2,
                       **(undefined8 **)(puVar10 + 4),uVar5,param_1[0x2a]);
    if (uVar7 == 1) {
LAB_14008cbf2:
      uVar15 = 0x17;
      goto LAB_14008cc13;
    }
    if ((uVar7 & 0xfffffffd) == 0) {
      if (uVar7 != 0) {
        return;
      }
      lVar17 = *param_1;
      pcVar11 = *(code **)(lVar17 + 0x1f8);
      if (pcVar11 == (code *)0x0) goto LAB_14008c9fb;
      goto LAB_14008c9e5;
    }
  }
  else {
    lVar17 = lVar3;
LAB_14008c9e5:
    if ((*(char *)(lVar17 + 0xc5) != '\0') || (*(char *)((longlong)param_1 + 0x10c) != '\0')) {
LAB_14008c9fb:
      plVar12 = (longlong *)param_1[2];
      if (plVar12 == (longlong *)0x0) {
        if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
          *(undefined1 *)((longlong)param_1 + 0x23) = 1;
        }
        plVar12 = FUN_1400119b0(param_1);
        if (plVar12 == (longlong *)0x0) {
          return;
        }
      }
      lVar17 = (longlong)iVar14 * 0x20;
      FUN_140082750(param_1,"DELETE FROM %Q.sqlite_master WHERE name=%Q AND type=\'trigger\'",
                    *(undefined8 *)(*(longlong *)(lVar3 + 0x20) + lVar17),*param_2);
      lVar3 = param_1[2];
      iVar8 = **(int **)(*(longlong *)(*param_1 + 0x20) + 0x18 + lVar17) + 1;
      iVar9 = *(int *)(lVar3 + 0x98);
      lVar17 = (longlong)iVar9;
      if (iVar9 < *(int *)(lVar3 + 0x9c)) {
        *(int *)(lVar3 + 0x98) = iVar9 + 1;
        lVar3 = *(longlong *)(lVar3 + 0x90);
        *(undefined4 *)(lVar3 + lVar17 * 0x18) = 0x62;
        *(int *)(lVar3 + 4 + lVar17 * 0x18) = iVar14;
        *(undefined4 *)(lVar3 + 8 + lVar17 * 0x18) = 1;
        *(int *)(lVar3 + 0xc + lVar17 * 0x18) = iVar8;
        *(undefined8 *)(lVar3 + 0x10 + lVar17 * 0x18) = 0;
      }
      else {
        FUN_1400535b0(lVar3,0x62,iVar14,1,iVar8);
      }
      plVar6 = (longlong *)*param_2;
      iVar9 = (int)plVar12[0x13];
      if (iVar9 < *(int *)((longlong)plVar12 + 0x9c)) {
        lVar17 = (longlong)iVar9;
        *(int *)(plVar12 + 0x13) = iVar9 + 1;
        lVar3 = plVar12[0x12];
        *(undefined4 *)(lVar3 + lVar17 * 0x18) = 0x97;
        *(int *)(lVar3 + 4 + lVar17 * 0x18) = iVar14;
        puVar1 = (undefined8 *)(lVar3 + 8 + lVar17 * 0x18);
        *puVar1 = 0;
        puVar1[1] = 0;
      }
      else {
        iVar9 = FUN_1400535b0((longlong)plVar12,0x97,iVar14,0,0);
      }
      if (*(char *)(*plVar12 + 99) != '\0') {
        return;
      }
      if (iVar9 < 0) {
        iVar9 = (int)plVar12[0x13] + -1;
      }
      FUN_1400537b0(plVar12,(longlong)iVar9 * 0x18 + plVar12[0x12],plVar6,0);
      return;
    }
    uVar7 = (*pcVar11)(*(undefined8 *)(lVar17 + 0x200),9,pcVar18,0,uVar5,param_1[0x2a]);
    if (uVar7 == 1) goto LAB_14008cbf2;
    if ((uVar7 & 0xfffffffd) == 0) {
      if (uVar7 != 0) {
        return;
      }
      goto LAB_14008c9fb;
    }
  }
  uVar15 = 1;
LAB_14008cc13:
  FUN_1400117e0(param_1);
  *(undefined4 *)(param_1 + 3) = uVar15;
  return;
LAB_14008c980:
  if (uVar7 == 0) goto LAB_14008c989;
  goto LAB_14008c935;
}

